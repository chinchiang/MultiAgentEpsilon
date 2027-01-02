import base64
import json
import sys

import pytest
from security_harness import container_http
from tests.test_lifecycle import FakeDocker


def test_host_paths_cannot_be_used_as_container_identity(tmp_path):
    with pytest.raises(ValueError, match='^invalid\\ candidate\\ container\\ identity$'):
        container_http.BoundedClient(str(tmp_path / 'app.sock'))


@pytest.mark.parametrize('data', [
    {'status': True, 'headers': [], 'body': ''}, {'status': 200, 'headers': [], 'body': 'not-base64!'},
    {'status': 200, 'headers': [], 'body': '', 'extra': True},
    {'status': 200, 'headers': [], 'body': base64.b64encode(b'x' * 65537).decode()},
    {'status': 200, 'body': ''},
    {'status': 200, 'headers': {'server': 'uvicorn'}, 'body': ''},
    {'status': 200, 'headers': [['server']], 'body': ''},
    {'status': 200, 'headers': [['server', 'uvicorn\r\nx-item: carol-private']], 'body': ''},
    {'status': 200, 'headers': [['server', 'uvicorné']], 'body': ''},
    {'status': 200, 'headers': [['x-item', 'v']] * 33, 'body': ''},
    {'status': 200, 'headers': [['x-item', 'v' * 1025]], 'body': ''},
])
def test_forged_bridge_envelope_cannot_expand_host_response(tmp_path, monkeypatch, data):
    FakeDocker.cli(tmp_path, monkeypatch, ("exec", 0, json.dumps(data).encode()))
    client = container_http.BoundedClient('epsilon-isolated-' + 'a' * 16 + '-app')
    with pytest.raises(ValueError, match='^(?:Only\\ base64\\ data\\ is\\ allowed|container\\ HTTP\\ body\\ too\\ large|invalid\\ container\\ HTTP\\ envelope)$'):
        client.get('/health')


def test_bridge_headers_reach_the_oracle_unchanged(tmp_path, monkeypatch):
    # host 不得替空本文補上 content-length，否則 204 契約會被掩蓋。 / The host must not synthesize content-length for an empty body.
    headers = [['date', 'Mon, 12 Oct 2026 04:40:29 GMT'], ['server', 'uvicorn'],
               ['content-type', 'application/json'], ['x-item', 'carol-private']]
    data = {'status': 204, 'headers': headers, 'body': ''}
    FakeDocker.cli(tmp_path, monkeypatch, ("exec", 0, json.dumps(data).encode()))
    response = container_http.BoundedClient('epsilon-isolated-' + 'a' * 16 + '-app').delete('/items/1')
    assert [[name.decode(), value.decode()] for name, value in response.headers.raw] == headers


def test_bridge_stdout_flood_is_bounded():
    with pytest.raises(ValueError, match='envelope too large'):
        container_http.bounded_output([sys.executable, '-c',
                                       'import os; os.write(1,b"x"*200000)'], b'{}', limit=1024)


def test_bridge_nonreading_child_is_timed_out():
    with pytest.raises(TimeoutError, match='^container\\ HTTP\\ deadline\\ exceeded$'):
        container_http.bounded_output([sys.executable, '-c', 'import time; time.sleep(30)'],
                                      b'x' * 16384, timeout=0.2)


def test_every_docker_call_targets_the_isolation_daemon():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    sources = [*root.glob("security_harness/*.py"), *root.glob("scripts/*.py")]
    offenders = [p.name for p in sources if p.name != "processes.py"
                 and ("['docker'" in p.read_text() or '["docker"' in p.read_text())]
    assert offenders == []


CONTAINER = 'epsilon-isolated-' + 'a' * 16 + '-app'
ENVELOPE = json.dumps({'status': 204, 'headers': [], 'body': ''}).encode()


def test_bridge_timeout_is_a_distinct_deadline_error():
    # 呼叫端靠這個型別把橋接逾時與其他錯誤分開。 / Callers rely on this type to tell a bridge timeout from other errors.
    with pytest.raises(container_http.DeadlineExceeded, match='^container\\ HTTP\\ deadline\\ exceeded$'):
        container_http.bounded_output([sys.executable, '-c', 'import time; time.sleep(30)'], b'{}', timeout=0.2)
    assert issubclass(container_http.DeadlineExceeded, TimeoutError)


def test_child_that_closes_stdout_but_keeps_running_is_a_deadline_error():
    code = 'import os, time; os.close(1); time.sleep(30)'
    with pytest.raises(container_http.DeadlineExceeded):
        container_http.bounded_output([sys.executable, '-c', code], b'', timeout=0.5)


def test_request_timeout_is_capped_and_follows_the_evaluation_deadline(monkeypatch):
    monkeypatch.setattr(container_http.time, 'monotonic', lambda: 100.0)
    assert container_http.BoundedClient(CONTAINER).timeout() == container_http.REQUEST_SECONDS
    later = 100.0 + container_http.REQUEST_SECONDS + 5
    assert container_http.BoundedClient(CONTAINER, deadline=later).timeout() == container_http.REQUEST_SECONDS
    assert container_http.BoundedClient(CONTAINER, deadline=101.5).timeout() == 1.5


@pytest.mark.parametrize('deadline', [100.0, 99.0])
def test_request_after_the_evaluation_deadline_starts_no_child(tmp_path, monkeypatch, deadline):
    started = FakeDocker.cli(tmp_path, monkeypatch, ('exec', 0, ENVELOPE))
    monkeypatch.setattr(container_http.time, 'monotonic', lambda: 100.0)
    with pytest.raises(container_http.DeadlineExceeded):
        container_http.BoundedClient(CONTAINER, deadline=deadline).get('/health')
    assert started() == []


def test_request_cap_leaves_room_above_the_in_container_socket_timeout():
    from pathlib import Path
    import re
    source = (Path(__file__).resolve().parents[1] / 'security/runtime/request.py').read_text()
    inner = max(int(value) for value in re.findall(r'timeout\((\d+)\)|timeout=(\d+)', source) for value in value if value)
    assert container_http.REQUEST_SECONDS >= inner + 5


def test_unreapable_child_does_not_replace_the_original_error(monkeypatch):
    import subprocess

    class Stuck(subprocess.Popen):
        def wait(self, timeout=None):
            if timeout == 5:
                raise subprocess.TimeoutExpired(self.args, timeout)
            return super().wait(timeout)

    monkeypatch.setattr(container_http.bounded_output.__globals__['subprocess'], 'Popen', Stuck)
    with pytest.raises(ValueError, match='envelope too large'):
        container_http.bounded_output([sys.executable, '-c', 'import os; os.write(1,b"x"*200000)'], b'{}', limit=1024)


def _read_response(raw):
    from io import BytesIO
    from security.runtime.request import read_response
    return read_response(BytesIO(raw))


@pytest.mark.parametrize("size", [0, 1, 65536])
def test_bridge_reads_one_bounded_response_and_preserves_headers(size):
    body = b"x" * size
    raw = b"HTTP/1.1 200 OK\r\nX-Item: value\r\nContent-Length: %d\r\n\r\n" % size + body
    assert _read_response(raw) == (200, [("X-Item", "value"), ("Content-Length", str(size))], body)


def test_bridge_accepts_204_without_length():
    assert _read_response(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n") == (
        204, [("Connection", "close")], b"")


@pytest.mark.parametrize("raw", [
    b"HTTP/1.1 200 OK\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nxx",
    b"HTTP/1.1 204 No Content\r\n\r\nx",
    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 100 Continue\r\n\r\n",
    b"HTTP/1.1 200 OK\nContent-Length: 0\n\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n" + b"X: v\r\n" * 32 + b"\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n" + (b"X: " + b"v" * 1024 + b"\r\n") * 16 + b"\r\n",
])
def test_bridge_refuses_ambiguous_or_unbounded_wire_response(raw):
    with pytest.raises(ValueError):
        _read_response(raw)


@pytest.mark.parametrize("length", ["+1", "-1", "01", "1, 1", "65537", "1 ", "1.0"])
def test_bridge_requires_canonical_length(length):
    with pytest.raises(ValueError):
        _read_response(f"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\nx".encode())


@pytest.mark.parametrize("name,value", [
    ("Content-Length", "1"), ("content-length", "2"), ("Transfer-Encoding", "chunked"),
    ("Content-Encoding", "gzip"), (" Content-Length", "1"), ("Content-Length ", "1"),
    ("Connection", "keep-alive"), ("Trailer", "Date"), ("X-Item", "a" * 1025),
])
def test_bridge_and_host_reject_invalid_framing(tmp_path, monkeypatch, name, value):
    headers = [["Content-Length", "1"], [name, value]]
    data = {"status": 200, "headers": headers, "body": "eA=="}
    FakeDocker.cli(tmp_path, monkeypatch, ("exec", 0, json.dumps(data).encode()))
    with pytest.raises(ValueError):
        container_http.BoundedClient(CONTAINER).get("/health")
    raw = f"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n{name}: {value}\r\n\r\nx"
    with pytest.raises(ValueError):
        _read_response(raw.encode())


@pytest.mark.parametrize("status,headers,body", [
    (200, [], "eA=="), (200, [["Content-Length", "2"]], "eA=="),
    (200, [["Content-Length", "01"]], "eA=="), (204, [], "eA=="),
    (204, [["content-length", "0"]], ""), (101, [], ""),
])
def test_host_refuses_inconsistent_response_before_httpx(tmp_path, monkeypatch, status, headers, body):
    data = {"status": status, "headers": headers, "body": body}
    FakeDocker.cli(tmp_path, monkeypatch, ("exec", 0, json.dumps(data).encode()))
    with pytest.raises(ValueError):
        container_http.BoundedClient(CONTAINER).get("/health")


def test_host_rejects_duplicate_envelope_fields(tmp_path, monkeypatch):
    raw = b'{"status":204,"status":204,"headers":[],"body":""}'
    FakeDocker.cli(tmp_path, monkeypatch, ("exec", 0, raw))
    with pytest.raises(ValueError):
        container_http.BoundedClient(CONTAINER).get("/health")


@pytest.mark.parametrize("valid", [True, False])
def test_bridge_process_reads_to_eof_and_keeps_failure_private(valid):
    import socket
    import subprocess
    from pathlib import Path

    # 只改接已配對的 Unix 通訊端，執行原始橋接入口。 / Redirect only the socket to a connected Unix pair.
    script = Path(__file__).resolve().parents[1] / "security/runtime/request.py"
    code = """
import os, runpy, socket, sys
def local(sock, address):
    assert address == '/tmp/epsilon-http.sock'
    os.dup2(int(sys.argv[1]), sock.fileno())
    sock.settimeout(3)
socket.socket.connect = local
runpy.run_path(sys.argv[2], run_name='__main__')
"""
    payload = {"method": "GET", "path": "/health", "headers": {}, "json": None}
    peer, endpoint = socket.socketpair()
    with peer, endpoint:
        peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
        if not valid:
            peer.sendall(b"private-marker")
        peer.shutdown(socket.SHUT_WR)
        process = subprocess.run([sys.executable, "-I", "-c", code, str(endpoint.fileno()), str(script)],
                                 pass_fds=(endpoint.fileno(),), input=json.dumps(payload).encode(),
                                 capture_output=True, timeout=5)
        stdout, stderr = process.stdout, process.stderr
        endpoint.close()
        peer.settimeout(2)
        with peer.makefile("rb") as stream:
            assert b"Connection: close\r\n" in stream.readlines()
        if valid:
            assert process.returncode == 0 and not stderr
            assert json.loads(stdout) == {"status": 200, "headers": [["Content-Length", "2"]], "body": "e30="}
        else:
            assert process.returncode == 1 and not stdout and not stderr
