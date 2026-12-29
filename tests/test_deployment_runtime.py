"""Explicit evidence export measures this startup, never another serialized instance."""

import json
import os
import stat

import pytest
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from vmware_policy import serve


def server():
    app = FastMCP("deployment-fixture")

    @app.tool(annotations=ToolAnnotations(readOnlyHint=True))
    def read_fixture() -> dict:
        raise AssertionError("No backend/tool is invoked by evidence export")

    @app.tool(annotations=ToolAnnotations(readOnlyHint=False))
    def write_fixture() -> dict:
        raise AssertionError("No mutation is invoked by evidence export")

    return app


def test_default_startup_does_not_create_evidence(tmp_path, monkeypatch):
    app = server()
    calls = []
    monkeypatch.setattr(app, "run", lambda **kw: calls.append(True))
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir() if p.is_file()}
    serve.run_server(app, skill="test")
    assert (
        calls == [True]
        and {p.name: p.read_bytes() for p in tmp_path.iterdir() if p.is_file()} == before
    )


def test_export_captures_actual_filtered_startup_not_reachability(tmp_path, monkeypatch, capsys):
    app = server()
    path = tmp_path / "evidence.json"
    calls = []
    monkeypatch.setenv("VMWARE_TEST_MCP_EXPOSE", "all")
    monkeypatch.setattr(app, "run", lambda **kw: calls.append(path.exists()))
    serve.run_server(app, skill="test", expose="read", deployment_evidence=path)
    value = json.loads(path.read_text(encoding="utf-8"))
    assert calls == [True]
    assert value["schema_version"] == 1
    assert value["phase"] == "configured_prebind"
    assert value["measurement_scope"] == "effective_at_capture"
    assert value["current_effective"] == "unknown"
    assert value["reachability"] == "not_tested"
    assert value["process"]["pid"] == os.getpid()
    assert value["exposure"]["mode"] == "read"
    assert value["exposure"]["retained_write_tools"] == []
    assert value["tools"] == ["read_fixture"]
    assert value["network_auth"]["status"] == "not_applicable"
    assert capsys.readouterr().out == ""
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_existing_output_is_preserved_and_service_stops(tmp_path, monkeypatch):
    path = tmp_path / "evidence.json"
    path.write_text("preserve", encoding="utf-8")
    app = server()
    calls = []
    monkeypatch.setattr(app, "run", lambda **kw: calls.append(True))
    with pytest.raises(SystemExit) as exc:
        serve.run_server(app, skill="test", deployment_evidence=path)
    assert exc.value.code == 2 and path.read_text(encoding="utf-8") == "preserve" and not calls


def test_export_hides_secret_paths_and_public_names(tmp_path, monkeypatch):
    app = server()
    path = tmp_path / "evidence.json"
    monkeypatch.setattr(app, "run", lambda **kw: None)
    serve.run_server(
        app,
        skill="test",
        public_name="SECRET-SENTINEL.invalid",
        token_file=str(tmp_path / "TOKEN-SENTINEL"),
        key=str(tmp_path / "PRIVATE-KEY-SENTINEL"),
        deployment_evidence=path,
    )
    text = path.read_text(encoding="utf-8")
    assert "SENTINEL" not in text
    assert json.loads(text)["transport"] == "stdio"


def test_invalid_transport_has_no_evidence(tmp_path):
    path = tmp_path / "evidence.json"
    with pytest.raises(SystemExit) as exc:
        serve.run_server(server(), skill="test", transport="invalid", deployment_evidence=path)
    assert exc.value.code == 2 and not path.exists()


def test_export_failure_is_friendly_and_stops(tmp_path, monkeypatch, capsys):
    path = tmp_path / "PRIVATE-PATH-SENTINEL" / "report.json"
    app = server()
    calls = []
    monkeypatch.setattr(app, "run", lambda **kw: calls.append(True))
    with pytest.raises(SystemExit) as exc:
        serve.run_server(app, skill="test", deployment_evidence=path)
    assert exc.value.code == 2 and not calls and not path.exists()
    output = capsys.readouterr()
    assert "SENTINEL" not in output.err and "Traceback" not in output.err


def test_network_snapshot_is_measured_after_actual_auth_configuration(tmp_path, monkeypatch):
    import uvicorn

    from vmware_policy import tokens

    secret = tokens.create_token("fixture")
    app = server()
    path = tmp_path / "http-evidence.json"
    observed = []
    monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: observed.append(path.exists()))
    serve.run_server(
        app, skill="test", transport="http", host="127.0.0.1", deployment_evidence=path
    )
    value = json.loads(path.read_text(encoding="utf-8"))
    assert observed == [True]
    assert value["phase"] == "configured_prebind" and value["reachability"] == "not_tested"
    assert value["network_auth"]["bearer_verifier_attached"] is True
    assert value["network_auth"]["usable_token_count"] == 1
    assert value["network_auth"]["roles_enabled"] is False
    assert value["network_auth"]["token_file_permissions"]["v2"] == "not_applicable"
    assert secret not in path.read_text(encoding="utf-8") and str(tokens.token_file()) not in path.read_text(encoding="utf-8")


def test_symlink_destination_preserves_target(tmp_path, monkeypatch):
    target = tmp_path / "owned.json"
    target.write_text("preserved", encoding="utf-8")
    link = tmp_path / "link.json"
    try:
        link.symlink_to(target)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip("Windows link privilege unavailable")
        raise
    app = server()
    calls = []
    monkeypatch.setattr(app, "run", lambda **kw: calls.append(True))
    with pytest.raises(SystemExit) as exc:
        serve.run_server(app, skill="test", deployment_evidence=link)
    assert exc.value.code == 2 and not calls and target.read_text(encoding="utf-8") == "preserved"
