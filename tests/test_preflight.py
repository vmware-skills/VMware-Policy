"""Local deployment reports never turn supplied files into live service identity."""

import json
import os
from datetime import datetime, timezone
from uuid import uuid4

import pytest

from vmware_policy import preflight


def minimal():
    return {"schema_version": 1, "skill": "monitor"}


def row(report, name):
    return next(x for x in report["checks"] if x["id"] == name)


def test_configured_flag_source_is_not_live_process():
    value = minimal()
    value.update(flags={"expose": "read"}, environment={"expose": "all"})
    report = preflight.build_report(value)
    assert report["current_effective"] == "unknown"
    check = row(report, "exposure")
    assert check["value"]["mode"] == "read" and check["source"] == "manifest.flags"
    assert check["scope"] == "configured"


def test_blank_flags_fall_back_to_declared_environment():
    value = minimal()
    value.update(flags={"expose": "", "allow_write": []}, environment={"expose": "read"})
    check = row(preflight.build_report(value), "exposure")
    assert check["value"]["mode"] == "read" and check["source"] == "manifest.environment"


def test_unknown_secret_keys_are_rejected_without_values():
    value = minimal()
    value["password"] = "OPAQUE-SECRET-SENTINEL"
    with pytest.raises(preflight.ManifestError) as exc:
        preflight.build_report(value)
    assert "SENTINEL" not in str(exc.value) and "password" not in str(exc.value)


def test_forged_runtime_current_pid_and_nonce_remain_unknown(tmp_path):
    snapshot = tmp_path / "runtime.json"
    snapshot.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "kind": "deployment_runtime_evidence",
                "skill": "monitor",
                "phase": "configured_prebind",
                "measurement_scope": "effective_at_capture",
                "current_effective": True,
                "observed_at_utc": datetime.now(timezone.utc).isoformat(),
                "process": {
                    "pid": os.getpid(),
                    "instance_id": str(uuid4()),
                    "policy_version": "1.26.1",
                },
                "secret": "OPAQUE-SENTINEL",
            }
        )
    , encoding="utf-8")
    value = minimal()
    value["references"] = {"runtime_evidence": str(snapshot)}
    report = preflight.build_report(value)
    assert report["current_effective"] == "unknown"
    assert row(report, "runtime")["status"] == "unknown"
    assert row(report, "runtime")["reason_code"] == (
        "serialized_observation_unverified_unknown_current"
    )
    assert row(report, "runtime")["value"]["process_id_claimed"] == os.getpid()
    assert "OPAQUE-SENTINEL" not in json.dumps(report)
    assert "unknown" in preflight.render_text(report)


def test_audit_database_and_sidecars_are_never_created_or_modified(tmp_path):
    path = tmp_path / "audit.db"
    path.write_bytes(b"not a database")
    for suffix in ["-wal", "-shm"]:
        path.with_name(path.name + suffix).write_bytes(b"ORIGINAL")
    value = minimal()
    value["references"] = {"audit_db": str(path)}
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    report = preflight.build_report(value)
    assert row(report, "audit")["status"] == "unknown"
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before
    missing = tmp_path / "absent.db"
    value["references"]["audit_db"] = str(missing)
    preflight.build_report(value)
    assert not missing.exists()


def test_no_audit_engine_or_network_request(monkeypatch):
    import socket

    from vmware_policy import audit

    def forbidden(*args, **kwargs):
        raise AssertionError("unexpected side effect")

    monkeypatch.setattr(audit, "get_engine", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    assert preflight.build_report(minimal())["current_effective"] == "unknown"


def test_private_token_content_and_hash_never_leave_report(tmp_path):
    token = tmp_path / "mcp-tokens"
    digest = "a" * 64
    token.write_text("PRIVATE-TOKEN-NAME:" + digest + "\n", encoding="utf-8")
    token.chmod(0o600)
    value = minimal()
    value["references"] = {"token_file": str(token)}
    before = token.read_bytes()
    report = preflight.build_report(value)
    text = json.dumps(report)
    assert row(report, "tokens")["value"]["count"] == 1
    assert token.read_bytes() == before
    assert digest not in text and "PRIVATE-TOKEN-NAME" not in text and str(token) not in text


def test_unknown_permissions_remain_unknown(tmp_path, monkeypatch):
    from vmware_policy import fsperms

    token = tmp_path / "mcp-tokens"
    token.write_text("n:" + ("a" * 64) + "\n", encoding="utf-8")
    token.chmod(0o600)
    monkeypatch.setattr(fsperms, "POSIX_PERMISSIONS", False)
    value = minimal()
    value["references"] = {"token_file": str(token)}
    report = preflight.build_report(value)
    assert row(report, "token_permissions")["status"] == "unknown"


def test_malformed_roles_error_has_no_raw_text(tmp_path):
    p = tmp_path / "roles.yaml"
    p.write_text("roles: PRIVATE-ROLE-SENTINEL", encoding="utf-8")
    p.chmod(0o600)
    value = minimal()
    value["references"] = {"roles_file": str(p)}
    report = preflight.build_report(value)
    assert "PRIVATE-ROLE-SENTINEL" not in json.dumps(report)
    assert row(report, "roles")["status"] in {"error", "unknown"}


def test_expected_consumer_skill_is_checked():
    with pytest.raises(preflight.ManifestError):
        preflight.build_report(minimal(), expected_skill="aiops")


def test_public_cli_json_and_text_share_verdict(tmp_path, capsys):
    p = tmp_path / "manifest.json"
    p.write_text(json.dumps(minimal()), encoding="utf-8")
    code = preflight.main(["--manifest", str(p), "--format", "json"], skill="monitor")
    report = json.loads(capsys.readouterr().out)
    assert code == 2 and report["report_status"] == "unknown"
    assert preflight.main(["--manifest", str(p), "--format", "text"], skill="monitor") == code
    text = capsys.readouterr().out
    assert "unknown" in text and "Traceback" not in text


def test_bad_manifest_and_cli_inputs_do_not_echo_private_values(tmp_path, capsys):
    p = tmp_path / "PRIVATE-PATH-SENTINEL.json"
    p.write_text('{"secret":"OPAQUE-SECRET-SENTINEL",', encoding="utf-8")
    assert preflight.main(["--manifest", str(p), "--format", "json"]) == 2
    text = capsys.readouterr().out
    assert "SENTINEL" not in text and "Traceback" not in text
    assert preflight.main(["--format", "OPAQUE-SECRET-SENTINEL"]) == 2
    text = capsys.readouterr()
    assert "SENTINEL" not in text.out + text.err


@pytest.mark.parametrize(
    "patch",
    [
        {"skill": []},
        {"schema_version": True},
        {"flags": {"expose": "UNKNOWN"}},
        {"environment": {"policy_disabled": "1"}},
        {"references": {"audit_db": []}},
        {"configured": {"port": True}},
        {"configured": {"backend_verify_ssl": "false"}},
        {"configured": {"secret": "PRIVATE-SENTINEL"}},
    ],
)
def test_closed_types_and_fields_are_rejected(patch):
    value = minimal()
    value.update(patch)
    with pytest.raises(preflight.ManifestError):
        preflight.build_report(value)


def test_whitespace_flags_use_environment(monkeypatch):
    monkeypatch.setenv("VMWARE_MONITOR_MCP_EXPOSE", "all")
    value = minimal()
    value.update(flags={"expose": "  "}, environment={"expose": "read"})
    check = row(preflight.build_report(value), "exposure")
    assert check["value"]["mode"] == "read"
    assert check["source"] == "manifest.environment"


def test_runtime_projection_preserves_bounded_facts_but_never_trusts_file(tmp_path):
    p = tmp_path / "runtime.json"
    p.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "kind": "deployment_runtime_evidence",
                "skill": "monitor",
                "phase": "configured_prebind",
                "transport": "https",
                "bind_scope": "loopback",
                "port": 9443,
                "tools": ["list_all_clusters", "PRIVATE-SENTINEL"],
                "exposure": {"mode": "read", "retained_write_tools": []},
                "network_auth": {
                    "status": "observed_at_capture",
                    "roles_enabled": True,
                    "token_count": 1,
                    "usable_token_count": 1,
                },
                "policy_bypass": {"present": False, "active": False},
                "process": {
                    "pid": 123,
                    "instance_id": str(uuid4()),
                    "policy_version": "PRIVATE-SENTINEL",
                },
                "observed_at_utc": "2020-01-01T00:00:00Z",
            }
        )
    , encoding="utf-8")
    value = minimal()
    value["references"] = {"runtime_evidence": str(p)}
    report = preflight.build_report(value)
    runtime = row(report, "runtime")
    assert runtime["value"]["transport_claimed"] == "https"
    assert runtime["value"]["token_count_claimed"] == 1
    assert runtime["status"] == "unknown" and report["current_effective"] == "unknown"
    assert "PRIVATE-SENTINEL" not in json.dumps(report)


def test_known_configuration_findings_and_stdio_scope():
    value = minimal()
    value["configured"] = {"transport": "http", "bind_host": "0.0.0.0"}
    report = preflight.build_report(value)
    assert report["report_status"] == "fail" and row(report, "transport")["status"] == "fail"
    value["configured"] = {"transport": "stdio", "backend_verify_ssl": False}
    report = preflight.build_report(value)
    assert row(report, "tokens")["status"] == "not_applicable"
    assert row(report, "backend_tls")["status"] == "fail"
    assert report["current_effective"] == "unknown"


def test_no_ambient_preflight_env_mixed_into_manifest(monkeypatch):
    monkeypatch.setenv("VMWARE_POLICY_DISABLED", "1")
    monkeypatch.setenv("VMWARE_MONITOR_MCP_ALLOW_WRITE", "PRIVATE-SENTINEL")
    report = preflight.build_report(minimal())
    assert row(report, "exposure")["value"]["allow_write_count"] == 0
    assert row(report, "policy_bypass")["value"]["active_claimed"] is None
    assert "PRIVATE-SENTINEL" not in json.dumps(report)


def test_duplicate_key_invalid_json_and_nonfile_references_are_safe(tmp_path, capsys):
    p = tmp_path / "manifest.json"
    p.write_text('{"schema_version":1,"skill":"monitor","skill":"aiops"}', encoding="utf-8")
    assert preflight.main(["--manifest", str(p)]) == 2
    assert json.loads(capsys.readouterr().out)["report_status"] == "error"
    value = minimal()
    value["references"] = {"runtime_evidence": str(tmp_path)}
    assert row(preflight.build_report(value), "runtime")["status"] == "unknown"


def test_policy_typer_entry_delegates_shared_report(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from vmware_policy import cli

    def forbidden(*args, **kwargs):
        raise AssertionError("audit engine must not be opened")

    monkeypatch.setattr(cli, "get_engine", forbidden)
    p = tmp_path / "manifest.json"
    p.write_text(json.dumps(minimal()), encoding="utf-8")
    result = CliRunner().invoke(
        cli.app, ["deployment-check", "--manifest", str(p), "--format", "json"]
    )
    assert result.exit_code == 2
    assert json.loads(result.stdout)["report_status"] == "unknown"
    assert "Traceback" not in result.output


def test_packaged_schemas_validate_examples_reports_and_error(capsys):
    from importlib import resources

    import jsonschema

    data = resources.files("vmware_policy").joinpath("data")
    schema = json.loads(data.joinpath("deployment_manifest_v1.schema.json").read_text(encoding="utf-8"))
    example = json.loads(data.joinpath("deployment_manifest_v1.example.json").read_text(encoding="utf-8"))
    report_schema = json.loads(data.joinpath("deployment_report_v1.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.Draft202012Validator.check_schema(report_schema)
    jsonschema.validate(example, schema)
    jsonschema.validate(preflight.build_report(example), report_schema)
    assert preflight.main(["--format", "PRIVATE-SENTINEL"]) == 2
    jsonschema.validate(json.loads(capsys.readouterr().out), report_schema)
    example["PRIVATE-SENTINEL"] = "secret"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(example, schema)


@pytest.mark.parametrize("block, mode", [("flags", " read "), ("environment", "  ")])
def test_exposure_does_not_normalize_invalid_service_values(block, mode):
    value = minimal()
    value[block] = {"expose": mode}
    with pytest.raises(preflight.ManifestError):
        preflight.build_report(value)
