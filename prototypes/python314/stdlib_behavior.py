"""隔離容器內的標準函式庫回歸檢查。 / Standard library regression checks inside an isolated container."""
import asyncio
import http.client
import io
import json
import ssl


def response_check():
    class Response:
        def __init__(self, second):
            self.second = second

        def makefile(self, mode):
            return io.BytesIO(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: ' + self.second + b'\r\n\r\n')

    http.client.HTTPResponse(Response(b'0')).begin()
    try:
        http.client.HTTPResponse(Response(b'1')).begin()
    except http.client.HTTPException:
        return True
    return False


async def upgrade_check():
    class Handoff(Exception):
        pass

    class Transport:
        _start_tls_compatible = True

        def pause_reading(self):
            pass

        def set_protocol(self, protocol):
            # 在接手時檢查資料歸屬，隨即停止。 / Check buffer ownership at handoff and stop there.
            raise Handoff(protocol._incoming.pending)

    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    protocol = asyncio.StreamReaderProtocol(reader)
    reader.feed_data(b'x')
    try:
        await loop.start_tls(Transport(), protocol, ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
                             server_hostname='localhost')
    except Handoff as state:
        if state.args == (1,) and not reader._buffer:
            return True
        if state.args == (0,) and reader._buffer == b'x':
            return False
    raise ValueError('unexpected TLS handoff')


async def certificate_check():
    async def close(reader, writer):
        writer.close()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain('/test/test.crt', '/test/test.key')
    async with await asyncio.start_server(close, '127.0.0.1', 0, ssl=context) as server:
        port = server.sockets[0].getsockname()[1]

        async def certificate(host):
            return await asyncio.to_thread(ssl.get_server_certificate, (host, port),
                                           ca_certs='/test/test.crt', timeout=4)

        trusted = await certificate('localhost')
        try:
            other = await certificate('127.0.0.1')
        except ssl.SSLCertVerificationError as exc:
            if exc.verify_code != 64:
                raise
            return True
        if trusted != other:
            raise ValueError('unexpected test certificate')
        return False


async def main():
    print(json.dumps({'CVE-2026-147483': response_check(), 'CVE-2026-159501': await upgrade_check(),
                      'CVE-2026-19552': await certificate_check()}))


if __name__ == '__main__':
    asyncio.run(asyncio.wait_for(main(), 15))
