"""Safe measurement of this MCP startup; serialized output is historical evidence.

This module creates no listener, credentials or audit database.  Its only write is
an operator-requested, exclusive report export.  A file is never a live-process
identity credential, including when its PID, nonce and timestamp look current.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from vmware_policy import __version__
from vmware_policy.fsperms import check_secret_file
from vmware_policy.tokens import FileTokenVerifier, list_token_info


class EvidenceError(ValueError):
    """A requested export could not be produced; no private input in the message."""


def _bind_scope(host: str) -> str:
    if host == "localhost":
        return "loopback"
    try:
        return "loopback" if ipaddress.ip_address(host).is_loopback else "non_loopback"
    except ValueError:
        return "unverified_name"


def _measure(server: Any, opts: Any, exposure: Any) -> dict[str, Any]:
    """Called by serve only after actual configuration, not on manifest input."""
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", opts.skill):
        raise EvidenceError("Cannot export this instance identity.")
    try:
        tools = asyncio.run(server.list_tools())
        names = sorted(t.name for t in tools)
        if any(not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", n) for n in names):
            raise EvidenceError("Cannot export the tool registry.")
    except Exception as exc:
        raise EvidenceError("Cannot measure the configured tool registry.") from exc
    if exposure is None:
        raise EvidenceError("Resolved exposure measurement is unavailable.")
    auth: dict[str, Any] = {"status": "not_applicable"}
    if opts.transport != "stdio":
        verifier = getattr(server, "_token_verifier", None)
        auth = {"status": "unknown", "caller_role_inventory": "not_measured"}
        if isinstance(verifier, FileTokenVerifier):
            auth["bearer_verifier_attached"] = True
            try:
                rows = list_token_info(verifier._store.path)
                enabled = verifier._store.roles_enabled()
                auth.update(
                    status="observed_at_capture",
                    token_count=len(rows),
                    usable_token_count=sum(row.usable for row in rows),
                    roles_enabled=enabled,
                    token_file_permissions={
                        "legacy": check_secret_file(verifier._store.path).verdict,
                        "v2": check_secret_file(verifier._store.v2_path).verdict
                        if enabled
                        else "not_applicable",
                    },
                )
            except (OSError, ValueError):
                auth["token_metadata"] = "unknown"
    return {
        "schema_version": 1,
        "kind": "deployment_runtime_evidence",
        "phase": "configured_prebind",
        "measurement_scope": "effective_at_capture",
        "current_effective": "unknown",
        "reachability": "not_tested",
        "source": "in_process_startup",
        "observed_at_utc": datetime.now(timezone.utc).isoformat(),
        "process": {"pid": os.getpid(), "instance_id": str(uuid4()), "policy_version": __version__},
        "skill": opts.skill,
        "transport": opts.transport,
        "bind_scope": _bind_scope(opts.host),
        "port": opts.port if opts.transport != "stdio" else None,
        "tools": names,
        "exposure": {
            "mode": exposure.expose,
            "retained_write_tools": list(exposure.kept_write),
            "scope": "process_registry_not_caller_role",
        },
        "network_auth": auth,
        "listener_tls": {
            "configured": opts.transport == "https",
            "certificate_provided": opts.certfile is not None,
            "key_provided": opts.keyfile is not None,
            "handshake_validation": "not_observed",
        },
        "backend_tls": {"status": "not_observed"},
        "policy_bypass": {
            "present": "VMWARE_POLICY_DISABLED" in os.environ,
            "active": os.environ.get("VMWARE_POLICY_DISABLED") == "1",
        },
        "audit": {"status": "not_observed", "writeability": "unknown"},
        "reread_scope": "unverified_historical_observation_unknown_current",
    }


def export_startup(server: Any, opts: Any, exposure: Any, destination: Path) -> None:
    """Write one explicit export; preserve any pre-existing file or link."""
    value = _measure(server, opts, exposure)
    data = (json.dumps(value, indent=2) + "\n").encode("utf-8")
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        with os.fdopen(os.open(destination, flags, 0o600), "wb") as stream:
            stream.write(data)
    except OSError as exc:
        raise EvidenceError(
            "Deployment evidence export failed; choose a new writable report path."
        ) from exc
