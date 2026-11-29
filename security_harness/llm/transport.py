"""有限額的 HTTP 與 AWS CLI 傳輸，不重新導向、重試或保存原始錯誤。

Bounded HTTP and AWS CLI transports. No redirects, retries or raw error logs."""
import asyncio
import fcntl
import json
import math
import os
import stat
import sys
from urllib.parse import urlsplit

import httpx

from ..scope import MODEL_CALL_CEILING
from ..supervision import child_environment, gated_command, release_async_group, terminate_async_group
from .gateway import ModelError

RESPONSE_BYTES = 131072



class IOTimeout(TimeoutError):
    """單次 HTTP 讀寫逾時，與整體呼叫期限分開記錄。 / A single HTTP I/O timeout, recorded apart from the call deadline."""

def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ModelError("INVALID_RESPONSE", "JSON_DUPLICATE_KEY")
            result[key] = value
        return result

    def invalid(_):
        raise ModelError("INVALID_RESPONSE", "JSON_NONFINITE")

    def finite(raw):
        value = float(raw)
        if not math.isfinite(value):
            raise ModelError("INVALID_RESPONSE", "JSON_NONFINITE")
        return value

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_constant=invalid, parse_float=finite)
        if not isinstance(value, dict):
            raise ModelError("INVALID_RESPONSE", "ENVELOPE_SCHEMA")
        return value
    except UnicodeError:
        raise ModelError("INVALID_RESPONSE", "JSON_ENCODING") from None
    except json.JSONDecodeError:
        raise ModelError("INVALID_RESPONSE", "JSON_SYNTAX") from None
    except (ValueError, RecursionError):
        raise ModelError("INVALID_RESPONSE", "ENVELOPE_SCHEMA") from None


def validate_url(url):
    try:
        if (type(url) is not str or any(ord(c) <= 32 or ord(c) > 126 for c in url)
                or '\\' in url):
            raise ValueError('invalid URL characters')
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or '%' in parsed.netloc
                or parsed.username is not None or parsed.password is not None
                or '?' in url or '#' in url or parsed.port not in (None, 443)):
            raise ValueError("invalid destination")
        return parsed
    except ValueError:
        raise ModelError("CONFIGURATION") from None


def validate_ca_bundle(path):
    """驗證單一供應商的 CA 憑證束路徑：必須存在、不可為符號連結，且為可讀的一般檔案。

    Validate a per-provider CA bundle path: must exist, not be a symlink, and be a readable regular file."""
    if type(path) is not str or not path.strip():
        raise ModelError("CONFIGURATION")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise ModelError("CONFIGURATION") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ModelError("CONFIGURATION")
    finally:
        os.close(fd)
    return path


class JsonHTTP:
    """目的地僅來自可信 adapter 設定，不取自提示詞。注入 transport 只供離線測試，正式環境保留代理與 CA 信任；gateway 提供涵蓋串流讀取的總期限。

The destination comes only from trusted adapter config, never a prompt.

    Injected transport is for offline tests. Production retains proxy/CA trust.
    The gateway supplies the overall deadline, including streaming body reads.
    """

    def __init__(self, transport=None, timeout_seconds=10, ca_bundle=None):
        if type(timeout_seconds) not in (int, float) or not 0 < timeout_seconds <= MODEL_CALL_CEILING:
            raise ValueError('invalid HTTP timeout')
        self.transport = transport
        self.timeout_seconds = timeout_seconds
        self.ca_bundle = validate_ca_bundle(ca_bundle) if ca_bundle is not None else None
        self.trust_env = True

    def validate(self, url):
        return validate_url(url)

    async def get(self, url, headers):
        return await self.request('GET', url, headers, None)

    async def post(self, url, headers, payload):
        return await self.request('POST', url, headers, payload)

    async def request(self, method, url, headers, payload):
        self.validate(url)
        try:
            verify = True if self.ca_bundle is None else self.ca_bundle
            async with httpx.AsyncClient(transport=self.transport, timeout=self.timeout_seconds,
                                        follow_redirects=False, trust_env=self.trust_env,
                                        verify=verify) as client:
                async with client.stream(method, url, headers={**headers, "Accept-Encoding": "identity"},
                                         json=payload) as response:
                    status = response.status_code
                    if 300 <= status < 400:
                        raise ModelError("REDIRECT")
                    if status in (401, 403):
                        raise ModelError("AUTHENTICATION")
                    if status == 429:
                        raise ModelError("RATE_LIMIT")
                    if status == 400:
                        # 只診斷已知設定拒絕，絕不 / Diagnose known configuration rejections only. Never
                        # 保存可能回顯提示詞或機密的供應商原文。 / retain provider text, which can echo prompts or secrets.
                        detail = None
                        if (response.headers.get('content-encoding', 'identity').lower() == 'identity' and
                                response.headers.get('content-type', '').split(';')[0].strip() == 'application/json'):
                            body = bytearray()
                            async for chunk in response.aiter_raw():
                                if len(body) + len(chunk) > 8192:
                                    break
                                body.extend(chunk)
                            else:
                                try:
                                    error = strict_json(body).get('error')
                                    message = error.get('message') if isinstance(error, dict) else None
                                    if type(message) is str:
                                        normalized = ''.join(c for c in message.lower() if 'a' <= c <= 'z')
                                        if any(k in normalized for k in ('thinkingconfig', 'thinkinglevel', 'thinkingbudget')):
                                            detail = 'THINKING_CONFIGURATION'
                                        elif any(k in normalized for k in ('responsejsonschema', 'responseschema', 'responsemimetype')):
                                            detail = 'OUTPUT_CONFIGURATION'
                                except ModelError:
                                    pass
                        raise ModelError('HTTP_ERROR', detail)
                    if status != 200:
                        raise ModelError("HTTP_ERROR")
                    if response.headers.get("content-encoding", "identity").lower() != "identity":
                        raise ModelError("INVALID_RESPONSE", "HTTP_CONTENT_TYPE")
                    if response.headers.get("content-type", "").split(";")[0].strip() != "application/json":
                        raise ModelError("INVALID_RESPONSE", "HTTP_CONTENT_TYPE")
                    body = bytearray()
                    async for chunk in response.aiter_raw():
                        if len(body) + len(chunk) > RESPONSE_BYTES:
                            raise ModelError("RESPONSE_LIMIT")
                        body.extend(chunk)
                    return strict_json(body)
        except httpx.TimeoutException:
            raise IOTimeout from None
        except httpx.HTTPError:
            raise ModelError("TRANSPORT") from None


CLI_DIAGNOSTIC_BYTES = 8192


def cli_failure(stderr):
    """將 AWS CLI 失敗映射為固定分類，不保存可能回顯請求、帳號或 ARN 的原始文字。

Map a failed AWS CLI call to a fixed category. The provider/CLI text itself is
    never kept: it can echo request content, account IDs or ARNs."""
    text = ''.join(c for c in stderr.decode('utf-8', 'replace').lower() if 'a' <= c <= 'z')
    if 'validationexception' in text and 'outputconfig' in text:
        return ModelError('PROVIDER_FAILURE', 'OUTPUT_CONFIGURATION')
    if any(k in text for k in ('expiredtoken', 'unrecognizedclient', 'accessdeniedexception',
                               'invalidclienttokenid', 'tokenhasexpired', 'unabletolocatecredentials')):
        return ModelError('AUTHENTICATION')
    if any(k in text for k in ('throttlingexception', 'toomanyrequests', 'servicequotaexceeded')):
        return ModelError('RATE_LIMIT')
    return ModelError('PROVIDER_FAILURE')


# SSO 與臨時憑證所需的 AWS 名稱；其他 AWS_*（端點、CA、資料路徑、角色）會改變 CLI 載入什麼或連到哪裡。 / The AWS names
# SSO and temporary credentials need; any other AWS_* (endpoints, CA, data path, roles) changes what the CLI loads or
# where it connects.
AWS_ALLOWED_ENV = frozenset({"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
                             "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"})
# 一律強制：不查 EC2 metadata、不重試、不開 pager、不用設定檔端點、不自動提示。 / Always forced: no EC2 metadata, no
# retries, no pager, no configured endpoints and no auto-prompt.
AWS_FORCED_ENV = {"AWS_EC2_METADATA_DISABLED": "true", "AWS_MAX_ATTEMPTS": "1", "AWS_PAGER": "",
                  "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true", "AWS_CLI_AUTO_PROMPT": "off"}


def aws_child_environment(environ=os.environ):
    """AWS CLI 子程序的環境：白名單內的 AWS 設定與基本程序、代理、CA 變數，再套上強制值。

The AWS CLI child's environment: allowlisted AWS settings and basic process,
    proxy and CA variables, then the forced values.
    """
    # TMPDIR 沿用 model worker 本次執行的暫存目錄。 / TMPDIR stays the model worker's run temporary directory.
    env = child_environment(environ, AWS_ALLOWED_ENV | {"TMPDIR"})
    env.update(AWS_FORCED_ENV)
    return env


class AwsCLI:
    """使用設定的 AWS 憑證鏈，不用 shell 或互動登入。JSON 放在封存的匿名 Linux 記憶體檔案，不經命令參數或檔案系統 payload；stdin 只傳登記握手。取消或逾時時終止專用群組並回收 CLI。

Use the configured AWS credential chain. No shell or interactive login.

    Request JSON uses a sealed anonymous Linux memory file, never a command argument
    or filesystem payload. stdin carries only the registration handshake.
    Kill the dedicated process group and reap the CLI on cancellation/timeout.
    """

    def __init__(self, executable="aws", run_directory=None, timeout_seconds=20):
        # 讀取逾時等於該供應商的呼叫期限，連線逾時不超過 10 秒；上限同 JsonHTTP。 / The read timeout equals the
        # provider's call deadline and the connect timeout is at most 10 seconds; the ceiling matches JsonHTTP.
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MODEL_CALL_CEILING:
            raise ValueError("invalid AWS CLI timeout")
        self.executable = executable
        self.run_directory = run_directory
        self.timeout_seconds = timeout_seconds

    async def converse(self, region, payload):
        # CLI 與 credential_process 只看見白名單內的 AWS 設定與基本程序／代理／CA 環境，不傳入 GH_TOKEN、其他供應商權杖或端點覆寫。
        # / The CLI and any credential_process helper see only the allowlisted AWS settings and basic process/proxy/CA
        # context: never GH_TOKEN, other providers' tokens or endpoint overrides.
        env = aws_child_environment(os.environ)
        # 此處 AWS CLI v2 無法解析以管線提供的 /dev/stdin JSON。 / AWS CLI v2 cannot parse the JSON from a pipe-backed /dev/stdin here.
        # memfd 提供可 seek 的輸入，封存可防止子程序修改。 / memfd provides a seekable input; seals prevent any child from modifying it.
        # Python 未提供常數名稱時使用 Linux ABI 常數。 / Linux ABI constants are used when the Python build omits their names.
        fd = os.memfd_create("epsilon-aws-input", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            with os.fdopen(os.dup(fd), 'wb') as handle:
                handle.write(json.dumps(payload).encode())
            os.lseek(fd, 0, os.SEEK_SET)
            fcntl.fcntl(fd, getattr(fcntl, 'F_ADD_SEALS', 1033), 0x000F)
            input_path = f"file:///proc/self/fd/{fd}"
            command = gated_command([
                self.executable, "bedrock-runtime", "converse", "--region", region,
                "--cli-input-json", input_path, "--output", "json", "--no-cli-pager",
                "--cli-connect-timeout", str(min(10, self.timeout_seconds)),
                "--cli-read-timeout", str(self.timeout_seconds)], gated=self.run_directory is not None)
            process = await asyncio.create_subprocess_exec(*command,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE, env=env, start_new_session=True,
                pass_fds=(fd,))
        finally:
            os.close(fd)
        try:
            await release_async_group(self.run_directory, process, gated=self.run_directory is not None)
            async def read_stdout():
                body = bytearray()
                while chunk := await process.stdout.read(4096):
                    body.extend(chunk)
                    if len(body) > RESPONSE_BYTES:
                        raise ModelError("RESPONSE_LIMIT")
                return body

            async def read_stderr():
                # 只保留小段前綴供分類，其餘持續讀取丟棄， / Keep at most a small prefix for classification; drain the rest
                # 避免大量輸出的 CLI 塞滿管線而阻塞。 / so a chatty CLI cannot block on a full pipe.
                head = bytearray()
                while chunk := await process.stderr.read(4096):
                    if len(head) < CLI_DIAGNOSTIC_BYTES:
                        head.extend(chunk[:CLI_DIAGNOSTIC_BYTES - len(head)])
                return bytes(head)

            body, diagnostic = await asyncio.gather(read_stdout(), read_stderr())
            if await process.wait() != 0:
                raise cli_failure(diagnostic)
            return strict_json(body)
        finally:
            # 清理失敗不得蓋掉原本的例外：閘道會把 TimeoutError 記成逾時。已登記的群組仍由監督程序收尾時終止。 / A cleanup
            # failure must not replace the original error, because the gateway records TimeoutError as a deadline.
            # Registered groups are still stopped when the supervisor finalizes.
            in_flight = sys.exc_info()[0] is not None
            try:
                await terminate_async_group(process)
            except Exception as exc:
                if not in_flight:
                    raise ModelError('PROVIDER_FAILURE') from exc
