"""Local, non-mutating deployment observations; files never attest a live service.

The manifest is an explicit projection, not an automatic config/env discovery API.
All output is constructed here from closed fields; raw paths, names, YAML/parser
errors and secret-file contents are deliberately absent from the report.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import platform
import stat
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from vmware_policy import __version__, exposure, fsperms, renames, roles, tokens

# Resource bounds for local input parsing, not a service policy or evidence TTL.
_MAX_BYTES = 1024 * 1024
_ROOT = {
    "schema_version",
    "skill",
    "observed_at_utc",
    "configured",
    "flags",
    "environment",
    "references",
}
_REFS = {"token_file", "roles_file", "audit_db", "runtime_evidence"}


class ManifestError(ValueError):
    """Fixed diagnostic; never includes caller-supplied fields, paths or values."""


def _invalid() -> None:
    raise ManifestError("Invalid deployment manifest; check the version-1 schema and field types.")


def _object(value: Any, keys: set[str]) -> dict:
    if type(value) is not dict or not set(value) <= keys:
        _invalid()
    return value


def _utc(value: Any) -> str:
    if not isinstance(value, str):
        _invalid()
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            _invalid()
        return parsed.astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError):
        _invalid()


def _validate(value: Any, expected_skill: str | None) -> dict:
    value = _object(value, _ROOT)
    known = {k.removeprefix("vmware-").replace("-", "_") for k in renames.table()} | {"policy"}
    if type(value.get("schema_version")) is not int or value["schema_version"] != 1:
        _invalid()
    if (
        type(value.get("skill")) is not str
        or value["skill"] not in known
        or (expected_skill and value["skill"] != expected_skill)
    ):
        _invalid()
    if "observed_at_utc" in value:
        _utc(value["observed_at_utc"])
    for name in ("flags", "environment"):
        block = _object(
            value.get(name, {}),
            {"expose", "allow_write"} | ({"policy_disabled"} if name == "environment" else set()),
        )
        mode = block.get("expose")
        if mode is not None and (
            type(mode) is not str
            or (mode not in ("", "all", "read") and not (name == "flags" and not mode.strip()))
        ):
            _invalid()
        writes = block.get("allow_write", [])
        if type(writes) is not list or any(type(n) is not str or not n.strip() for n in writes):
            _invalid()
        if "policy_disabled" in block and type(block["policy_disabled"]) is not bool:
            _invalid()
    cfg = _object(
        value.get("configured", {}),
        {
            "transport",
            "bind_host",
            "port",
            "public_name_present",
            "backend_verify_ssl",
            "certificate_present",
            "key_present",
        },
    )
    if "transport" in cfg and cfg["transport"] not in ("stdio", "http", "https"):
        _invalid()
    if "bind_host" in cfg and (type(cfg["bind_host"]) is not str or not cfg["bind_host"]):
        _invalid()
    if "port" in cfg and (type(cfg["port"]) is not int or not 1 <= cfg["port"] <= 65535):
        _invalid()
    for key in set(cfg) - {"transport", "bind_host", "port"}:
        if type(cfg[key]) is not bool:
            _invalid()
    refs = _object(value.get("references", {}), _REFS)
    if any(type(path) is not str or not path or "\x00" in path for path in refs.values()):
        _invalid()
    return value


def _pairs(items: list[tuple[str, Any]]) -> dict:
    result: dict = {}
    for key, value in items:
        if key in result:
            _invalid()
        result[key] = value
    return result


def _read(path: Path) -> str:
    # No pipes/devices/symlinks; O_NONBLOCK also prevents a replacement FIFO from blocking.
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("not_regular")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > _MAX_BYTES:
            raise ValueError("not_regular_or_too_large")
        data = stream.read(_MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
        if len(data) > _MAX_BYTES or (before.st_size, before.st_mtime_ns) != (
            after.st_size,
            after.st_mtime_ns,
        ):
            raise ValueError("changed_or_too_large")
    return data.decode("utf-8")


def _json(path: Path) -> dict:
    return json.loads(_read(path), object_pairs_hook=_pairs, parse_constant=lambda _: _invalid())


def _check(
    name: str,
    status: str,
    reason: str,
    source: str,
    value: dict | None = None,
    scope: str = "configured",
) -> dict:
    return {
        "id": name,
        "status": status,
        "reason_code": reason,
        "source": source,
        "scope": scope,
        "value": value or {},
    }


def _runtime(path: Path | None, skill: str) -> dict:
    result = _check(
        "runtime",
        "unknown",
        "no_live_instance_evidence",
        "reference.runtime_evidence",
        scope="unverified_historical",
    )
    if path is None:
        return result
    try:
        data = _json(path)
        if (
            type(data) is not dict
            or data.get("schema_version") != 1
            or data.get("kind") != "deployment_runtime_evidence"
            or data.get("skill") != skill
            or data.get("phase") != "configured_prebind"
        ):
            raise ValueError("shape")
        process = data["process"]
        pid = process["pid"]
        if type(pid) is not int or pid <= 0:
            raise ValueError("pid")
        result["value"] = {
            "observed_at_utc": _utc(data["observed_at_utc"]),
            "process_id_claimed": pid,
            "instance_id_claimed": str(UUID(process["instance_id"])),
            "phase_claimed": "configured_prebind",
            "reachability": "not_tested",
        }
        # Every selected value is still a claim from an unverified serialized file.
        projection = result["value"]
        for key, allowed in [
            ("transport", ("stdio", "http", "https")),
            ("bind_scope", ("loopback", "non_loopback", "unverified_name")),
        ]:
            if data.get(key) in allowed:
                projection[key + "_claimed"] = data[key]
        offered = data.get("tools")
        known = set(renames.table().get("vmware-" + skill.replace("_", "-"), {}).values())
        if type(offered) is list and all(type(n) is str for n in offered):
            projection["recognized_tools_claimed"] = sorted(set(offered) & known)
            projection["tool_count_claimed"] = len(offered)
            projection["unrecognized_tool_count"] = sum(n not in known for n in offered)
        exp = data.get("exposure")
        if type(exp) is dict and exp.get("mode") in ("all", "read"):
            projection["exposure_mode_claimed"] = exp["mode"]
            kept = exp.get("retained_write_tools")
            if type(kept) is list and all(type(n) is str for n in kept):
                projection["recognized_retained_writes_claimed"] = sorted(set(kept) & known)
        auth = data.get("network_auth")
        if type(auth) is dict:
            for key in ("token_count", "usable_token_count"):
                if type(auth.get(key)) is int and auth[key] >= 0:
                    projection[key + "_claimed"] = auth[key]
            for key in ("roles_enabled", "bearer_verifier_attached"):
                if type(auth.get(key)) is bool:
                    projection[key + "_claimed"] = auth[key]
        for block, keys in (
            ("listener_tls", ("configured", "certificate_provided", "key_provided")),
            ("policy_bypass", ("present", "active")),
        ):
            observed = data.get(block)
            if type(observed) is dict:
                for key in keys:
                    if type(observed.get(key)) is bool:
                        projection[block + "_" + key + "_claimed"] = observed[key]
        result["reason_code"] = "serialized_observation_unverified_unknown_current"
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        result["reason_code"] = "runtime_evidence_unavailable_or_invalid"
    return result


def _token_checks(path: Path | None) -> list[dict]:
    source = "reference.token_file"
    if path is None:
        return [
            _check(n, "unknown", "reference_not_supplied", source)
            for n in ("tokens", "token_permissions")
        ]
    try:
        paths = [path, tokens.v2_file(path)]
        present = [p for p in paths if p.exists()]
        for p in present:
            _read(p)  # Reject unsupported/oversized inputs before the existing pure parser.
        verdicts = [fsperms.check_secret_file(p).verdict for p in present]
        permission = (
            "fail"
            if "too_open" in verdicts
            else "unknown"
            if not verdicts or any(v != "ok" for v in verdicts)
            else "pass"
        )
        perms = _check(
            "token_permissions",
            permission,
            "private_file_metadata",
            source,
            {"verdicts": verdicts, "acl_verification": "not_implemented"},
        )
        rows = tokens.list_token_info(path)
        value = {
            "count": len(rows),
            "usable_count": sum(r.usable for r in rows),
            "roles_enabled": tokens.v2_file(path).exists(),
        }
        state = "pass" if value["usable_count"] else "fail"
        return [_check("tokens", state, "local_token_metadata", source, value), perms]
    except (OSError, ValueError, UnicodeError):
        return [
            _check("tokens", "error", "token_metadata_unavailable_or_refused", source),
            _check("token_permissions", "unknown", "permissions_unavailable_or_refused", source),
        ]


def _role_check(path: Path | None) -> dict:
    source = "reference.roles_file"
    if path is None:
        return _check("roles", "unknown", "reference_not_supplied", source)
    try:
        # Pure validation; RoleFile refresh with audit side effects is not used.
        text = _read(path)
        private = roles.check_owned_private(path)
        if private is not None:
            return _check(
                "roles", "unknown", "custom_roles_refused_private_file_unverified", source
            )
        parsed, problems = roles.parse_roles(text)
        return _check(
            "roles",
            "error" if problems else "pass",
            "local_roles_parse",
            source,
            {
                "custom_role_count": len(parsed),
                "invalid_role_count": len(problems),
                "activation": "unknown",
            },
        )
    except (OSError, ValueError, UnicodeError, TypeError, RecursionError):
        return _check("roles", "error", "roles_unavailable_or_invalid", source)


def _audit(path: Path | None) -> dict:
    result = _check(
        "audit",
        "unknown",
        "reference_not_supplied",
        "reference.audit_db",
        {"current_records": None, "writeability": "unknown"},
    )
    if path is not None:
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("not_regular")
            result["value"].update(
                exists=True,
                size_bytes=info.st_size,
                sidecars_present=any(
                    path.with_name(path.name + s).exists() for s in ("-wal", "-shm", "-journal")
                ),
            )
            result["reason_code"] = "metadata_only_active_record_completeness_unknown"
        except FileNotFoundError:
            result["value"]["exists"] = False
            result["reason_code"] = "audit_database_missing"
        except (OSError, ValueError):
            result["reason_code"] = "audit_metadata_unavailable"
    # Deliberately no SQLite open, get_engine, writable probe or database initialization.
    return result


def build_report(
    manifest: dict, *, expected_skill: str | None = None, reference_dir: Path | None = None
) -> dict:
    """Report explicit local projections. No automatic env/config/OPS_HOME discovery."""
    value = _validate(manifest, expected_skill)
    skill = value["skill"]
    refs = {
        k: (reference_dir or Path.cwd()) / Path(p) for k, p in value.get("references", {}).items()
    }
    checks: list[dict] = []
    flags, env = value.get("flags", {}), value.get("environment", {})
    chosen, source = (
        (flags, "manifest.flags")
        if ((flags.get("expose") or "").strip() or flags.get("allow_write"))
        else (env, "manifest.environment")
    )
    if not chosen.get("expose") and not chosen.get("allow_write"):
        source = "library.default"
    mode, writes = exposure.settings(
        skill,
        expose=(chosen.get("expose") or "").strip() or "all",
        allow_write=chosen.get("allow_write", []),
    )
    bad = mode == "all" and bool(writes)
    checks.append(
        _check(
            "exposure",
            "error" if bad else "unknown",
            "allow_write_requires_read" if bad else "registry_not_measured",
            source,
            {"mode": mode, "allow_write_count": len(writes), "actual_retained_tools": None},
        )
    )
    cfg = value.get("configured", {})
    transport = cfg.get("transport")
    scope = "unknown"
    if "bind_host" in cfg:
        host = cfg["bind_host"]
        try:
            scope = (
                "loopback"
                if (host == "localhost" or ipaddress.ip_address(host).is_loopback)
                else "non_loopback"
            )
        except ValueError:
            scope = "unverified_name"
    checks.append(
        _check(
            "transport",
            "fail" if transport == "http" and scope == "non_loopback" else "unknown",
            "configured_transport_not_listener_observation",
            "manifest.configured",
            {
                "transport": transport,
                "bind_scope": scope,
                "port": cfg.get("port"),
                "public_name_present": cfg.get("public_name_present"),
                "reachability": "not_tested",
            },
        )
    )
    cert, key = cfg.get("certificate_present"), cfg.get("key_present")
    checks.append(
        _check(
            "listener_tls",
            "fail" if transport == "https" and (cert is False or key is False) else "unknown",
            "no_tls_handshake_performed",
            "manifest.configured",
            {"certificate_present": cert, "key_present": key},
        )
    )
    verify = cfg.get("backend_verify_ssl")
    checks.append(
        _check(
            "backend_tls",
            "fail" if verify is False else "unknown",
            "configured_verify_no_backend_connection",
            "manifest.configured",
            {"verify_ssl": verify, "trust_chain": "not_observed"},
        )
    )
    disabled = env.get("policy_disabled")
    checks.append(
        _check(
            "policy_bypass",
            "fail" if disabled else "unknown",
            "declared_environment_only",
            "manifest.environment",
            {"declared": disabled is not None, "active_claimed": disabled},
        )
    )
    checks.append(_runtime(refs.get("runtime_evidence"), skill))
    if transport == "stdio":
        checks.extend(
            _check(n, "not_applicable", "stdio_has_no_network_bearer_roles", "manifest.configured")
            for n in ("tokens", "token_permissions", "roles")
        )
    else:
        checks.extend(_token_checks(refs.get("token_file")))
        checks.append(_role_check(refs.get("roles_file")))
    checks.append(_audit(refs.get("audit_db")))
    report_status = (
        "error"
        if any(c["status"] == "error" for c in checks)
        else "fail"
        if any(c["status"] == "fail" for c in checks)
        else "unknown"
    )
    installed = {}
    for package in ("vmware-policy", "vmware-" + skill.replace("_", "-")):
        try:
            installed[package] = version(package)
        except PackageNotFoundError:
            installed[package] = None
    return {
        "schema_version": 1,
        "kind": "deployment_security_report",
        "report_id": str(uuid4()),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "skill": skill,
        "manifest_observed_at_utc": _utc(value["observed_at_utc"])
        if "observed_at_utc" in value
        else None,
        "report_status": report_status,
        "current_effective": "unknown",
        "identity_scope": "this_preflight_process_not_service",
        "identity": {
            "policy_version": __version__,
            "python": platform.python_version(),
            "packages": installed,
        },
        "checks": checks,
    }


def render_text(report: dict) -> str:
    """Same verdict/scope as JSON; only the safe report projection reaches text."""
    lines = [
        f"Deployment report: {report['report_status']}; current effective: unknown",
        "Local configured / unverified historical evidence; reachability not tested.",
    ]
    lines.extend(
        f"{c['id']}: {c['status']} [{c['scope']}; {c['source']}] {c['reason_code']}"
        for c in report["checks"]
    )
    return "\n".join(lines)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ManifestError("Invalid arguments; use --manifest FILE --format json or text.")


def main(argv: list[str] | None = None, *, skill: str | None = None) -> int:
    parser = _Parser(
        prog="deployment-check", description="Read explicit local deployment evidence."
    )
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--format", choices=("json", "text"), default="json")
    try:
        args = parser.parse_args(argv)
        path = Path(args.manifest)
        report = build_report(
            _json(path), expected_skill=skill, reference_dir=path.absolute().parent
        )
    except SystemExit as exc:
        return int(exc.code)
    except (OSError, ValueError, TypeError, RecursionError):
        # Error output is a closed literal, including failures from parser/JSON/filesystem.
        print(
            '{"schema_version":1,"report_status":"error",'
            '"current_effective":"unknown","reason_code":"invalid_manifest_or_arguments",'
            '"remedy":"Check the version-1 manifest, readable references and --format."}'
        )
        return 2
    print(json.dumps(report, indent=2) if args.format == "json" else render_text(report))
    return {"pass": 0, "fail": 1, "unknown": 2, "error": 2}[report["report_status"]]


if __name__ == "__main__":
    raise SystemExit(main())
