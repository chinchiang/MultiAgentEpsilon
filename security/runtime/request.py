"""有限額的 HTTP bridge；socket 解析僅在候選容器中進行。回傳位元組均不可信，host oracle 另行驗證回應與資料庫狀態。

Bounded HTTP bridge. Socket resolution happens ONLY in the candidate container.

All returned bytes are untrusted; the host oracle separately checks them and DB state.
"""
import base64
import http.client
import json
import re
import socket
import sys


def read_response(stream):
    """只接受試點的單一固定長度回應，204 必須沒有本文。

    Accept one fixed-length fixture response. A 204 must have no body.
    """
    remaining = 16384

    def line():
        nonlocal remaining
        raw = stream.readline(min(remaining, 2052))
        if not raw.endswith(b'\r\n'):
            raise ValueError('incomplete or oversized HTTP line')
        remaining -= len(raw)
        return raw[:-2]

    match = re.fullmatch(rb'HTTP/1\.1 ([2-5][0-9]{2}) [\x20-\x7e]{0,128}', line())
    if not match:
        raise ValueError('invalid HTTP status')
    status = int(match[1])
    headers = []
    seen = set()
    length = None
    while raw := line():
        name, _, value = raw.partition(b':')
        value = value.lstrip(b' ')
        if (len(headers) >= 32 or not re.fullmatch(rb'[a-zA-Z0-9-]{1,1024}', name)
                or not re.fullmatch(rb'[\x20-\x7e]{1,1024}', value)):
            raise ValueError('invalid HTTP header')
        key = name.lower()
        if (key in seen or key in (b'transfer-encoding', b'content-encoding', b'trailer')
                or (key == b'connection' and value.lower() != b'close')):
            raise ValueError('unsupported HTTP header')
        seen.add(key)
        if key == b'content-length':
            if not re.fullmatch(rb'0|[1-9][0-9]{0,4}', value) or int(value) > 65536:
                raise ValueError('invalid HTTP length')
            length = int(value)
        headers.append((name.decode('ascii'), value.decode('ascii')))
    if (status == 204) != (length is None):
        raise ValueError('unexpected HTTP length')
    # 多讀一個位元組確認對端已關閉，防止只接受合法前綴。 / Require EOF after the body, not just a valid prefix.
    size = length or 0
    body = stream.read(size + 1)
    if len(body) != size:
        raise ValueError('HTTP body length mismatch')
    return status, headers, body


def main():
    raw = sys.stdin.buffer.read(16385)
    if len(raw) > 16384:
        raise ValueError("request too large")
    request = json.loads(raw)
    conn = http.client.HTTPConnection("localhost", timeout=3)
    conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.sock.settimeout(3)
    try:
        conn.sock.connect('/tmp/epsilon-http.sock')
        body = json.dumps(request['json']).encode() if request['json'] is not None else None
        headers = {**request['headers'], 'Connection': 'close'}
        if body is not None:
            headers['Content-Type'] = 'application/json'
        conn.request(request['method'], request['path'], body=body, headers=headers)
        # HTTPConnection 只送出請求，回應採用較嚴格的試點契約。 / Only use HTTPConnection to send the request.
        with conn.sock.makefile('rb') as stream:
            status, headers, content = read_response(stream)
        print(json.dumps({'status': status, 'headers': headers,
                          'body': base64.b64encode(content).decode('ascii')}))
    finally:
        conn.close()


if __name__ == '__main__':
    try:
        main()
    except Exception:
        # 此邊界不輸出回應、憑證、請求或例外原文。 / No response, credentials, request or exception text leaves this boundary.
        raise SystemExit(1)
