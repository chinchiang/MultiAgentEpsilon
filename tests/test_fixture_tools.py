"""本機資料庫與 HTTP 測試的故障復原。 / Failure recovery for the local database and HTTP smoke test."""
import json
import subprocess
from unittest.mock import Mock

import pytest

from scripts import dev_db, smoke_http


@pytest.mark.parametrize("action,failed_kind", [("status", "container"), ("stop", "container"), ("stop", "network")])
def test_database_query_failure_preserves_state(action, failed_kind, tmp_path, monkeypatch):
    state = tmp_path / "db.json"
    state.write_text("existing")
    monkeypatch.setattr(dev_db, "STATE", state)

    def docker(kind, command, *options, check=True):
        assert command == "ls"
        if kind == failed_kind:
            raise subprocess.CalledProcessError(1, "docker")
        return subprocess.CompletedProcess([], 0, stdout="")

    monkeypatch.setattr(dev_db, "docker", docker)
    assert dev_db.main([action]) == 3
    assert state.read_text() == "existing"


def test_confirmed_absence_allows_repeated_stop(tmp_path, monkeypatch):
    state = tmp_path / "db.json"
    state.touch()
    monkeypatch.setattr(dev_db, "STATE", state)
    monkeypatch.setattr(dev_db, "docker", Mock(return_value=subprocess.CompletedProcess([], 0, stdout="")))
    for _ in range(2):
        assert dev_db.main(["stop"]) == 0
        assert not state.exists()


@pytest.mark.parametrize("failure", ["spawn", "terminate"])
def test_server_failures_clean_database(failure, monkeypatch):
    cleanup = Mock()
    monkeypatch.setattr(smoke_http, "database_url", lambda: "local")
    monkeypatch.setattr(smoke_http, "seed", lambda _: ("fixture", {}))
    monkeypatch.setattr(smoke_http, "cleanup", cleanup)
    process = Mock()
    process.poll.return_value = None
    process.terminate.side_effect = OSError("terminate")
    popen = Mock(side_effect=OSError("spawn")) if failure == "spawn" else Mock(return_value=process)
    monkeypatch.setattr(smoke_http.subprocess, "Popen", popen)
    monkeypatch.setattr(smoke_http.httpx, "Client", Mock(side_effect=RuntimeError("client")))
    with pytest.raises(OSError, match=failure):
        smoke_http.run_checks({})
    cleanup.assert_called_once_with("local", "fixture")


def test_early_failure_replaces_success_report(tmp_path, monkeypatch):
    monkeypatch.setattr(smoke_http, "ROOT", tmp_path)
    path = tmp_path / "artifacts/http-smoke.json"

    def success(checks):
        assert json.loads(path.read_text())["status"] == "RUNNING"
        checks["owner_read"] = True

    with monkeypatch.context() as patch:
        patch.setattr(smoke_http, "run_checks", success)
        smoke_http.main([])
    first = json.loads(path.read_text())
    assert first["status"] == "PASS"
    monkeypatch.setattr(smoke_http, "database_url", Mock(side_effect=ValueError("private detail")))
    with pytest.raises(ValueError):
        smoke_http.main([])
    second = json.loads(path.read_text())
    assert second["run_id"] != first["run_id"]
    assert second["status"] == "ERROR" and second["checks"] == {}
    assert second["error_type"] == "ValueError"
    assert "private detail" not in path.read_text()
