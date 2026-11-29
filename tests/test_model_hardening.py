"""驗證審查綁定、文字、用量、身分與子程序環境的強化回歸。

Regression tests for review binding, text, usage, identity and child-environment hardening."""
import asyncio
import copy
import hashlib
import json

import pytest

from security_harness.llm import benchmark as bench
from security_harness.llm import benchmark_score as score
from security_harness.llm.adapters import BedrockAdapter, GeminiAdapter
from security_harness.llm.gateway import Gateway, MockAdapter, ModelError, Reply
from tests.test_model_benchmark import collected
from tests.test_model_gateway import GEMINI, cli_fixture, http_fixture, invoke


def test_reviews_cannot_be_swapped_between_providers_for_the_same_case(tmp_path):
    # B06 是兩個 mock 的分歧案例，交換答案會改變 FP／TN。 / B06 is where the two mock reviewers disagree, so a swap changes FP/TN metrics.
    data, _ = collected(tmp_path, ['mock-review-a', 'mock-review-b'], ['B06'])
    score.summarize(data)
    a, b = data['checks']
    assert a['review'] != b['review'] and a['review_id'] == b['review_id']
    for key in ('review', 'review_sha256'):
        a[key], b[key] = b[key], a[key]
    with pytest.raises(ValueError, match='unbound review'):
        score.summarize(data)


@pytest.mark.parametrize('tamper', ['text', 'missing-text', 'call-digest', 'failed-with-text'])
def test_review_must_be_rederived_from_its_own_provider_response(tmp_path, tamper):
    data, _ = collected(tmp_path, ['mock-review-a'], ['B01', 'B02'])
    check = data['checks'][0]
    if tamper == 'text':
        check['response_text'] = check['response_text'].replace('Offline', 'Edited')
    elif tamper == 'missing-text':
        del check['response_text']
    elif tamper == 'call-digest':
        next(c for c in data['calls'] if c['call_id'] == check['call_id'])['response_sha256'] = '0' * 64
    else:
        data['checks'][1].update(status='ERROR', code='REFUSED', review=None)
        data['checks'][1]['response_text'] = data['checks'][0]['response_text']
    with pytest.raises(ValueError, match='^(?:failed\\ attempt\\ contains\\ a\\ trusted\\ review|unbound\\ review)$'):
        score.summarize(data)


@pytest.mark.parametrize('text', ['C1 control \x9b here', 'line\u2028separator', 'bidi \u202eoverride',
                                  'zero\u200bwidth', 'tab\tinside', 'private \ue000 use', 'soft\u00adhyphen'])
def test_invisible_or_reordering_characters_are_rejected(text):
    assert not bench.bounded_text(text)


@pytest.mark.parametrize('text', ['Parameterized query prevents CWE-89.', '使用參數化查詢，沒有 SQL 注入。'])
def test_ordinary_text_including_cjk_is_accepted(text):
    assert bench.bounded_text(text)


def test_adjudication_refuses_a_stored_analysis_that_differs_from_the_recomputed_one(tmp_path):
    report, path = collected(tmp_path, case_ids=['B06'])
    edited = copy.deepcopy(report)
    edited['analysis']['adjudication'][0].update(status='REFERENCE_MATCH', reasons=[])
    path.write_text(json.dumps(edited))
    with pytest.raises(ValueError, match='stored analysis'):
        score.add_adjudication(path, 'B06', 'REFERENCE_CONFIRMED', 'synthetic-reviewer', 'Checked against reference.')
    path.write_text(json.dumps(report))
    assert score.add_adjudication(path, 'B06', 'REFERENCE_CONFIRMED', 'synthetic-reviewer', 'Checked against reference.')


def test_gemini_thinking_without_visible_output_count_cannot_skip_the_budget():
    value = copy.deepcopy(GEMINI)
    value['usageMetadata'] = {'promptTokenCount': 10, 'thoughtsTokenCount': 5000}
    http, _, _ = http_fixture(value)
    result, evidence = invoke(GeminiAdapter('synthetic-model', 'synthetic-key', http))
    assert result is None and evidence['code'] == 'INVALID_RESPONSE' and evidence['diagnostic'] == 'USAGE_SCHEMA'


def test_model_identity_is_keyed_per_run_and_never_the_plain_digest():
    model = 'arn:aws:bedrock:ap-southeast-1:123456789012:inference-profile/synthetic'
    first, second = Gateway(), Gateway()
    assert first.identity(model) == first.identity(model) != second.identity(model)
    assert hashlib.sha256(model.encode()).hexdigest() not in first.identity(model)


def test_provider_reported_model_drift_is_rejected(tmp_path):
    data, _ = collected(tmp_path, ['mock-review-a'], ['B01', 'B02'])
    calls = data['calls']
    calls[0]['reported_model_sha256'] = 'hmac-sha256:' + 'a' * 64
    calls[1]['reported_model_sha256'] = 'hmac-sha256:' + 'a' * 64
    score.summarize(data)
    calls[1]['reported_model_sha256'] = 'hmac-sha256:' + 'b' * 64
    with pytest.raises(ValueError, match='provider-reported model changed'):
        score.summarize(data)


def test_gateway_records_the_reported_serving_model():
    class Reporting(MockAdapter):
        async def generate(self, _):
            return Reply('ok', 1, 1, 'synthetic-model-2026-10-01')
    _, evidence = invoke(Reporting())
    assert evidence['reported_model_sha256'].startswith('hmac-sha256:')


def test_aws_cli_child_receives_only_aws_and_basic_process_context(tmp_path, monkeypatch):
    monkeypatch.setenv('GH_TOKEN', 'synthetic-github-token')
    monkeypatch.setenv('OTHER_PROVIDER_API_KEY', 'synthetic-provider-key')
    monkeypatch.setenv('AWS_PROFILE', 'synthetic-profile')
    monkeypatch.setenv('HTTPS_PROXY', 'http://proxy.invalid:3128')
    cli = cli_fixture(tmp_path, "import json, os\n"
        "assert 'GH_TOKEN' not in os.environ and 'OTHER_PROVIDER_API_KEY' not in os.environ\n"
        "assert os.environ['AWS_PROFILE'] == 'synthetic-profile'\n"
        "assert os.environ['HTTPS_PROXY'] == 'http://proxy.invalid:3128'\n"
        "print(json.dumps({'ok': True}))\n")
    assert asyncio.run(cli.converse('ap-southeast-1', {'modelId': 'synthetic'})) == {'ok': True}


def test_aws_settings_outside_the_allowlist_never_reach_the_cli():
    # 這些設定會改變 CLI 載入什麼或連到哪裡；白名單之外一律丟掉。 / These change what the CLI loads or where it
    # connects; anything outside the allowlist is dropped.
    from security_harness.llm.transport import aws_child_environment
    dropped = {"AWS_ROLE_ARN": "arn:aws:iam::123456789012:role/synthetic", "AWS_CA_BUNDLE": "/tmp/synthetic-ca.pem",
               "AWS_DATA_PATH": "/tmp/synthetic-models", "AWS_REGION": "us-east-1",
               "AWS_ENDPOINT_URL_BEDROCK_RUNTIME": "https://attacker.example.invalid"}
    assert not set(dropped) & set(aws_child_environment(dropped))


AWS_ALLOWED = {"AWS_PROFILE": "synthetic-profile", "AWS_DEFAULT_PROFILE": "synthetic-default",
               "AWS_CONFIG_FILE": ".state/bedrock/config", "AWS_SHARED_CREDENTIALS_FILE": ".state/bedrock/credentials",
               "AWS_ACCESS_KEY_ID": "ASIASYNTHETIC", "AWS_SECRET_ACCESS_KEY": "synthetic-secret",
               "AWS_SESSION_TOKEN": "synthetic-session"}
AWS_FORCED = {"AWS_EC2_METADATA_DISABLED": "true", "AWS_MAX_ATTEMPTS": "1", "AWS_PAGER": "",
              "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true", "AWS_CLI_AUTO_PROMPT": "off"}


def test_aws_cli_keeps_its_credential_chain_and_forced_settings_but_no_other_secret():
    # SSO 與臨時憑證需要這 7 個名稱；強制值蓋過操作者的設定。 / SSO and temporary credentials need these seven
    # names; the forced values override the operator's own.
    from security_harness.llm.transport import aws_child_environment
    basic = {"PATH": "/usr/bin", "HOME": "/home/synthetic", "HTTPS_PROXY": "http://proxy.invalid:3128",
             "SSL_CERT_FILE": "/etc/ssl/synthetic.pem"}
    environ = {**AWS_ALLOWED, **basic, "AWS_MAX_ATTEMPTS": "5", "AWS_PAGER": "less",
               "GH_TOKEN": "synthetic-github-token", "GEMINI_API_KEY": "synthetic-gemini-key"}
    assert aws_child_environment(environ) == {**AWS_ALLOWED, **basic, **AWS_FORCED}


def test_gated_aws_cli_receives_the_allowlisted_environment(tmp_path, monkeypatch):
    # 正式執行經過 model_process 閘門再 exec CLI；在那條路徑上觀察 CLI 實際收到的環境。 / Real runs exec the CLI
    # through the model_process gate; observe the environment the CLI actually receives on that path.
    import shutil
    import uuid
    from security_harness.supervision import prepare_run, run_directory, temporary_directory
    monkeypatch.setenv("AWS_PROFILE", "synthetic-profile")
    monkeypatch.setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/synthetic")
    monkeypatch.setenv("AWS_MAX_ATTEMPTS", "5")
    monkeypatch.setenv("GH_TOKEN", "synthetic-github-token")
    run_id = str(uuid.uuid4())
    prepare_run(tmp_path, run_id, operation="model-smoke")
    try:
        cli = cli_fixture(tmp_path, "import json, os\nprint(json.dumps(dict(os.environ)))\n")
        cli.run_directory = run_directory(tmp_path, run_id)
        seen = asyncio.run(cli.converse("ap-southeast-1", {"modelId": "synthetic"}))
    finally:
        shutil.rmtree(temporary_directory(run_id), ignore_errors=True)
    assert seen["AWS_PROFILE"] == "synthetic-profile" and seen["AWS_MAX_ATTEMPTS"] == "1"
    assert "AWS_ROLE_ARN" not in seen and "GH_TOKEN" not in seen
    assert list((run_directory(tmp_path, run_id) / "groups").iterdir()), "the CLI must have run through the gate"


@pytest.mark.parametrize('stderr,code,detail', [
    ('An error occurred (ValidationException) when calling the Converse operation: The model returned the '
     'following errors: output_config.format: Extra inputs are not permitted', 'PROVIDER_FAILURE', 'OUTPUT_CONFIGURATION'),
    ('An error occurred (ExpiredTokenException) when calling the Converse operation: The security token '
     'included in the request is expired', 'AUTHENTICATION', None),
    ('An error occurred (AccessDeniedException) when calling the Converse operation: User: '
     'arn:aws:sts::123456789012:assumed-role/synthetic/session is not authorized', 'AUTHENTICATION', None),
    ('An error occurred (ThrottlingException) when calling the Converse operation: Too many requests', 'RATE_LIMIT', None),
    ('An error occurred (ModelErrorException) when calling the Converse operation: private detail 123456789012',
     'PROVIDER_FAILURE', None),
])
def test_bedrock_cli_failures_are_classified_without_keeping_provider_text(tmp_path, stderr, code, detail):
    # 真實觀察：不支援 Bedrock 結構化輸出的 Claude 模型， / Observed live: a Claude model without Bedrock structured-output support only
    # 先前只回報無法解釋的 PROVIDER_FAILURE。 / surfaced as an unexplained PROVIDER_FAILURE before.
    cli = cli_fixture(tmp_path, 'import sys\nsys.stderr.write(' + repr(stderr) + ')\nsys.exit(254)\n')
    result, evidence = invoke(BedrockAdapter('global.anthropic.claude-synthetic', 'ap-southeast-1', cli))
    assert result is None and evidence['code'] == code and evidence['diagnostic'] == detail
    dumped = json.dumps(evidence)
    assert '123456789012' not in dumped and 'arn:aws' not in dumped and 'Extra inputs' not in dumped


def test_chatty_cli_stderr_cannot_block_the_response_or_be_stored(tmp_path):
    cli = cli_fixture(tmp_path, "import json, sys\nsys.stderr.write('x' * 1000000)\nsys.stderr.flush()\n"
                                "print(json.dumps({'ok': True}))\n")
    assert asyncio.run(cli.converse('ap-southeast-1', {'modelId': 'synthetic'})) == {'ok': True}


@pytest.mark.parametrize("provider,overrides", [
    ("glm", {"GLM_MODEL_ID": "replace-with-deployed-model-id", "GLM_CHAT_URL": "https://glm.internal.test/v1/chat/completions"}),
    ("glm", {"GLM_MODEL_ID": "synthetic-glm", "GLM_CHAT_URL": "https://local.example.invalid/v1/chat/completions"}),
    ("deepseek", {"DEEPSEEK_MODEL_ID": "replace-with-deployed-model-id",
                  "DEEPSEEK_CHAT_URL": "https://llm.iec.inventec/v1/chat/completions"}),
    ("deepseek", {"DEEPSEEK_MODEL_ID": "deepseek", "DEEPSEEK_CHAT_URL": "https://local.example.invalid/v1/chat/completions"}),
    ("gemini", {"GEMINI_MODEL_ID": "gemini-synthetic", "GEMINI_API_KEY": ""}),
    ("bedrock", {"BEDROCK_MODEL_ID": "", "BEDROCK_REGION": "ap-southeast-1"}),
])
def test_example_placeholders_are_configuration_errors(monkeypatch, provider, overrides):
    from scripts.model_smoke import configured_adapter
    from security_harness.llm.gateway import ModelError
    for name, value in overrides.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(ModelError) as caught:
        configured_adapter(provider, bound_roe_digest())
    assert caught.value.code == "CONFIGURATION"


@pytest.mark.parametrize("provider,prefix", [("glm", "GLM"), ("deepseek", "DEEPSEEK")])
def test_empty_optional_chat_key_means_no_key(tmp_path, monkeypatch, provider, prefix):
    from scripts.model_smoke import configured_adapter
    def allow(roe):
        roe["allowed_live_providers"] = sorted({*roe["allowed_live_providers"], provider})
        roe["allowed_remote_hosts"][provider] = ["chat.internal.test"]
    tampered_roe(tmp_path, monkeypatch, allow)
    monkeypatch.setenv(prefix + "_MODEL_ID", "synthetic-" + provider)
    monkeypatch.setenv(prefix + "_CHAT_URL", "https://chat.internal.test/v1/chat/completions")
    monkeypatch.setenv(prefix + "_API_KEY", "")
    adapter = configured_adapter(provider, bound_roe_digest())
    assert adapter._api_key is None and adapter.provider == adapter.family == provider


def test_reviewed_gateway_reaches_glm_but_disabled_deepseek_never_gets_a_key(monkeypatch):
    # GLM 仍以自己的設定連到已審查閘道；DeepSeek 已自 RoE 停用，主機清單為空，金鑰不會送出。
    # GLM still reaches the reviewed gateway with its own settings; DeepSeek is disabled in the RoE,
    # its host list is empty, and its key is never sent.
    from scripts.model_smoke import configured_adapter
    url = "https://llm.iec.inventec/v1/chat/completions"
    for prefix, model, key in (("GLM", "glm", "synthetic-glm-key"), ("DEEPSEEK", "deepseek", "synthetic-deepseek-key")):
        monkeypatch.setenv(prefix + "_MODEL_ID", model)
        monkeypatch.setenv(prefix + "_CHAT_URL", url)
        monkeypatch.setenv(prefix + "_API_KEY", key)
    glm = configured_adapter("glm", bound_roe_digest())
    assert (glm.provider, glm.model, glm._api_key) == ("glm", "glm", "synthetic-glm-key")
    with pytest.raises(ModelError) as caught:
        configured_adapter("deepseek", bound_roe_digest())
    assert caught.value.code == "CONFIGURATION"


def tampered_roe(tmp_path, monkeypatch, change):
    from pathlib import Path as _Path
    from security_harness.llm import config
    roe = json.loads((_Path(__file__).resolve().parents[1] / "security/model-roe.json").read_text())
    change(roe)
    (tmp_path / "security").mkdir()
    (tmp_path / "security/model-roe.json").write_text(json.dumps(roe))
    monkeypatch.setattr(config, "ROOT", tmp_path)


def test_worker_refuses_a_destination_from_an_unvalidated_roe(tmp_path, monkeypatch):
    # supervisor 驗證後 RoE 仍可能被換掉；worker 重新讀取時也須驗證。 / The RoE can still be swapped after the
    # supervisor validated it, so the worker's reread must validate too.
    from scripts.model_smoke import configured_adapter
    tampered_roe(tmp_path, monkeypatch, lambda roe: roe["allowed_remote_hosts"].update(glm=["10.0.0.1"]))
    monkeypatch.setenv("GLM_MODEL_ID", "glm")
    monkeypatch.setenv("GLM_CHAT_URL", "https://10.0.0.1/v1/chat/completions")
    monkeypatch.setenv("GLM_API_KEY", "synthetic-glm-key")
    with pytest.raises(ModelError) as caught:
        configured_adapter("glm", bound_roe_digest())
    assert caught.value.code == "CONFIGURATION"


def bound_roe_digest(root=None):
    from security_harness.llm import config
    return hashlib.sha256(((root or config.ROOT) / "security/model-roe.json").read_bytes()).hexdigest()


def live_settings(monkeypatch, provider):
    # 足以建立各 live adapter 的合成設定；不會發出呼叫。 / Synthetic settings that build each live adapter; no call is made.
    import sys
    values = {"gemini": {"GEMINI_MODEL_ID": "gemini-synthetic", "GEMINI_API_KEY": "synthetic-gemini-key"},
              "bedrock": {"BEDROCK_MODEL_ID": "synthetic-bedrock", "BEDROCK_REGION": "ap-southeast-1",
                          "AWS_CLI_PATH": sys.executable},
              "glm": {"GLM_MODEL_ID": "glm", "GLM_CHAT_URL": "https://llm.iec.inventec/v1/chat/completions"},
              "lmstudio": {"LMSTUDIO_MODEL_ID": "synthetic-local", "LMSTUDIO_BASE_URL": "http://127.0.0.1:1234/v1"}}
    for name, value in values[provider].items():
        monkeypatch.setenv(name, value)


@pytest.mark.parametrize("provider", ["gemini", "bedrock", "glm", "lmstudio"])
def test_live_adapter_needs_the_roe_its_run_was_bound_to(monkeypatch, provider):
    # supervisor 驗證並綁定的 RoE 之外，任何 live 供應商都不得建立。 / No live provider is built from an RoE other
    # than the one the supervisor validated and bound.
    from security_harness.llm import config
    live_settings(monkeypatch, provider)
    assert config.configured_adapter(provider, bound_roe_digest()) is not None
    with pytest.raises(ModelError) as caught:
        config.configured_adapter(provider, "0" * 64)
    assert caught.value.code == "CONFIGURATION"


@pytest.mark.parametrize("provider", ["gemini", "bedrock", "glm", "lmstudio"])
def test_bound_roe_that_does_not_allow_the_provider_builds_no_adapter(tmp_path, monkeypatch, provider):
    # 綁定的 RoE 本身未授權此供應商時，worker 重讀也須拒絕，含 loopback 的 LM Studio。 / The worker's reread refuses
    # a provider the bound RoE does not authorize, including loopback LM Studio.
    from security_harness.llm import config
    tampered_roe(tmp_path, monkeypatch, lambda roe: roe["allowed_live_providers"].remove(provider))
    live_settings(monkeypatch, provider)
    with pytest.raises(ModelError) as caught:
        config.configured_adapter(provider, bound_roe_digest())
    assert caught.value.code == "CONFIGURATION"


def test_smoke_worker_spends_nothing_after_the_bound_roe_is_swapped(tmp_path, monkeypatch):
    # supervisor 綁定 RoE 後換成另一份仍有效的 RoE；smoke worker 須拒絕 live 供應商，mock 照常執行。 / After the
    # supervisor bound the RoE it is swapped for another valid one; the smoke worker refuses the live provider and
    # still runs the mock.
    import uuid
    import scripts.model_smoke as smoke
    from security_harness.llm.lifecycle import persist, smoke_plan_digest
    report = smoke.initial_report(["mock", "lmstudio"], str(uuid.uuid4()))
    tampered_roe(tmp_path, monkeypatch, lambda roe: roe.update(max_calls_per_run=15))
    live_settings(monkeypatch, "lmstudio")
    # 換掉 RoE 也會改變實作雜湊並讓 worker 全部拒絕；此處固定雜湊，只驗證 live 授權這一層。 / Swapping the RoE also
    # changes the implementation digest and makes the worker refuse everything; pin the digest here to test only the
    # live authorization layer.
    from security_harness.llm import config
    monkeypatch.setattr(config, "implementation_digest", lambda: report["implementation_sha256"])
    persist(tmp_path / "artifacts" / report["run_id"] / "report.json", report)
    assert asyncio.run(smoke.run_worker(tmp_path, report["run_id"], smoke_plan_digest(report))) == 1
    data = json.loads((tmp_path / "artifacts" / report["run_id"] / "report.json").read_text())
    assert [(c["provider"], c["status"], c["code"]) for c in data["checks"]] == [
        ("mock", "SUCCESS", None), ("lmstudio", "ERROR", "CONFIGURATION")]
    assert data["reserved_calls"] == 1 and [c["provider"] for c in data["calls"]] == ["mock"]


def test_model_roe_no_longer_allows_live_deepseek():
    import json as _json
    from pathlib import Path as _Path
    from security_harness.scope import validate_model_roe
    roe = _json.loads((_Path(__file__).resolve().parents[1] / "security/model-roe.json").read_text())
    assert "deepseek" not in roe["allowed_live_providers"] and roe["allowed_remote_hosts"]["deepseek"] == []
    validate_model_roe(roe, ["glm"], 1)
    with pytest.raises(ValueError, match='^live\\ model\\ calls\\ are\\ outside\\ the\\ approved\\ model\\ RoE$'):
        validate_model_roe(roe, ["deepseek"], 1)


@pytest.mark.parametrize("model,label", [
    ("global.anthropic.claude-sonnet-4-5-20250929-v1:0", "global.anthropic.claude-sonnet-4-5-20250929-v1:0"),
    ("gemini-3.8-flash", "gemini-3.8-flash"),
    ("arn:aws:bedrock:ap-southeast-1:123456789012:inference-profile/x", "redacted"),
    ("arn:aws:bedrock:ap-southeast-1::foundation-model/x", "arn-redacted:foundation-model"),
    ("model with spaces", "redacted"),
])
def test_model_label_is_readable_without_account_identity(model, label):
    from security_harness.llm.gateway import Gateway
    assert Gateway.label(model) == label


@pytest.mark.parametrize("provider,variable,url", [
    ("glm", "GLM_CHAT_URL", "https://attacker.example/v1/chat/completions"),
    ("glm", "GLM_CHAT_URL", "https://169.254.169.254/v1/chat/completions"),
    ("deepseek", "DEEPSEEK_CHAT_URL", "https://attacker.example/v1/chat/completions"),
    ("deepseek", "DEEPSEEK_CHAT_URL", "https://llm.iec.inventec.attacker.example/v1/chat/completions"),
    ("lmstudio", "LMSTUDIO_BASE_URL", "https://unlisted.example/v1"),
    ("lmstudio", "LMSTUDIO_BASE_URL", "http://192.168.1.5:1234/v1"),
])
def test_keyed_providers_only_reach_reviewed_destinations(monkeypatch, provider, variable, url):
    # 未列入模型 RoE 的主機不能收到 API 金鑰。 / A host outside the model RoE never receives an API key.
    from scripts.model_smoke import configured_adapter
    monkeypatch.setenv("GLM_MODEL_ID", "synthetic-glm")
    monkeypatch.setenv("DEEPSEEK_MODEL_ID", "deepseek")
    monkeypatch.setenv("LMSTUDIO_MODEL_ID", "synthetic-local")
    monkeypatch.setenv(variable, url)
    with pytest.raises(ModelError) as caught:
        configured_adapter(provider, bound_roe_digest())
    assert caught.value.code == "CONFIGURATION"


def test_reviewed_remote_host_and_literal_loopback_are_accepted(tmp_path, monkeypatch):
    from security_harness.llm import config
    tampered_roe(tmp_path, monkeypatch, lambda roe: roe["allowed_remote_hosts"].update(lmstudio=["lmstudio.lab.example"]))
    monkeypatch.setenv("LMSTUDIO_MODEL_ID", "synthetic-local")
    for url in ("https://lmstudio.lab.example/v1", "http://127.0.0.1:1234/v1"):
        monkeypatch.setenv("LMSTUDIO_BASE_URL", url)
        assert config.configured_adapter("lmstudio", bound_roe_digest()) is not None


@pytest.mark.parametrize("value", ["https://[unbalanced/v1", "http://[::1/v1"])
def test_malformed_url_setting_is_a_configuration_error(monkeypatch, value):
    from security_harness.llm import config
    monkeypatch.setenv("LMSTUDIO_BASE_URL", value)
    with pytest.raises(ModelError) as caught:
        config.setting("LMSTUDIO_BASE_URL")
    assert caught.value.code == "CONFIGURATION"


@pytest.mark.parametrize("hosts", [None, [], {"glm": []}, {"glm": [], "lmstudio": []},
                                   {"glm": [], "deepseek": [], "lmstudio": ["*.example"]},
                                   {"glm": ["Upper.Example"], "deepseek": [], "lmstudio": []},
                                   {"glm": [], "deepseek": [], "lmstudio": ["a.b", "a.b"]},
                                   {"glm": [], "deepseek": [], "lmstudio": [], "gemini": []},
                                   {"glm": [], "deepseek": [], "lmstudio": ["10.0.0.0/8"]},
                                   # IP 字面值不能取代已審查的主機名稱。 / IP literals cannot stand in for reviewed host names.
                                   {"glm": ["169.254.169.254"], "deepseek": [], "lmstudio": []},
                                   {"glm": [], "deepseek": ["10.0.0.5"], "lmstudio": []},
                                   {"glm": [], "deepseek": [], "lmstudio": ["127.0.0.1"]},
                                   {"glm": ["llm.iec.-inventec"], "deepseek": [], "lmstudio": []},
                                   {"glm": ["llm.iec.inventec-"], "deepseek": [], "lmstudio": []},
                                   {"glm": ["localhost"], "deepseek": [], "lmstudio": []}])
def test_model_roe_rejects_malformed_destination_allowlists(hosts):
    import json as _json
    from pathlib import Path as _Path
    from security_harness.scope import validate_model_roe
    roe = _json.loads((_Path(__file__).resolve().parents[1] / "security/model-roe.json").read_text())
    validate_model_roe(roe, ["mock"])
    roe["allowed_remote_hosts"] = hosts
    with pytest.raises(ValueError, match='^live\\ model\\ calls\\ are\\ outside\\ the\\ approved\\ model\\ RoE$'):
        validate_model_roe(roe, ["mock"])


def test_model_roe_boundaries_are_inclusive():
    import json as _json
    from pathlib import Path as _Path
    from security_harness.scope import MODEL_PROVIDERS, validate_model_roe
    roe = _json.loads((_Path(__file__).resolve().parents[1] / "security/model-roe.json").read_text())
    every = [*MODEL_PROVIDERS, 'mock', 'mock-review-a', 'mock-review-b']
    allowed = list(roe["allowed_live_providers"])
    # 選用全部供應商、所有允許的真實供應商與最小呼叫上限都必須可接受。 / Selecting every provider, every allowed live
    # provider and the smallest call cap must all be accepted.
    validate_model_roe({**roe, "allowed_live_providers": list(MODEL_PROVIDERS)}, every, 0)
    validate_model_roe(roe, allowed, len(allowed))
    validate_model_roe({**roe, "max_calls_per_run": 1}, ["mock"], 1)


@pytest.mark.parametrize("count,valid", [(8, True), (9, False)])
def test_remote_host_allowlist_size_boundary(count, valid):
    from security_harness.scope import valid_remote_hosts
    hosts = {"glm": [], "deepseek": [], "lmstudio": [f"h{i}.example" for i in range(count)]}
    assert valid_remote_hosts(hosts) is valid


@pytest.mark.parametrize("host", ["llm.iec.inventec", "a.b", "x1.lab.example", "a-b.c-d.e2e"])
def test_reviewed_host_names_are_accepted(host):
    from security_harness.scope import valid_remote_hosts
    assert valid_remote_hosts({"glm": [host], "deepseek": [host], "lmstudio": []}) is True


def test_provider_env_includes_per_provider_ca_bundles_and_isolates_workers(tmp_path):
    from security_harness.llm import config, lifecycle
    assert "GLM_CA_BUNDLE" in config.PROVIDER_ENV["glm"]
    assert "DEEPSEEK_CA_BUNDLE" in config.PROVIDER_ENV["deepseek"]
    assert "LMSTUDIO_CA_BUNDLE" in config.PROVIDER_ENV["lmstudio"]
    environ = {
        "PATH": "/usr/bin",
        "SSL_CERT_FILE": "/etc/ssl/global.pem",
        "GLM_CA_BUNDLE": "/etc/ssl/glm.pem",
        "DEEPSEEK_CA_BUNDLE": "/etc/ssl/deepseek.pem",
        "LMSTUDIO_CA_BUNDLE": "/etc/ssl/lmstudio.pem",
    }
    gemini_env = lifecycle.model_worker_environment(environ, ["gemini"])
    assert gemini_env["SSL_CERT_FILE"] == "/etc/ssl/global.pem"
    assert "GLM_CA_BUNDLE" not in gemini_env
    assert "DEEPSEEK_CA_BUNDLE" not in gemini_env
    assert "LMSTUDIO_CA_BUNDLE" not in gemini_env

    glm_env = lifecycle.model_worker_environment(environ, ["glm"])
    assert glm_env["GLM_CA_BUNDLE"] == "/etc/ssl/glm.pem"
    assert "DEEPSEEK_CA_BUNDLE" not in glm_env
    assert "LMSTUDIO_CA_BUNDLE" not in glm_env


@pytest.mark.parametrize("kind", ["missing", "directory", "symlink", "unreadable", "whitespace"])
def test_configured_adapter_rejects_invalid_ca_bundle_before_io(tmp_path, monkeypatch, kind):
    from security_harness.llm import config
    from security_harness.llm.transport import JsonHTTP
    live_settings(monkeypatch, "glm")
    target = tmp_path / "real-ca.pem"
    target.write_text("synthetic-ca")
    if kind == "missing":
        bad_path = str(tmp_path / "missing.pem")
    elif kind == "directory":
        d = tmp_path / "ca-dir"
        d.mkdir()
        bad_path = str(d)
    elif kind == "symlink":
        link = tmp_path / "ca-link.pem"
        link.symlink_to(target)
        bad_path = str(link)
    elif kind == "unreadable":
        unreadable = tmp_path / "unreadable.pem"
        unreadable.write_text("synthetic-ca")
        unreadable.chmod(0o000)
        bad_path = str(unreadable)
    else:
        bad_path = "   "
    monkeypatch.setenv("GLM_CA_BUNDLE", bad_path)
    try:
        with pytest.raises(ModelError) as caught:
            config.configured_adapter("glm", bound_roe_digest(), http=JsonHTTP(timeout_seconds=30))
        assert caught.value.code == "CONFIGURATION"
    finally:
        if kind == "unreadable":
            (tmp_path / "unreadable.pem").chmod(0o600)


def test_configured_adapter_applies_valid_ca_bundle_only_to_that_provider(tmp_path, monkeypatch):
    import os
    from security_harness.llm import config
    from security_harness.llm.transport import JsonHTTP
    ca = tmp_path / "glm-ca.pem"
    ca.write_text("synthetic-glm-ca")
    live_settings(monkeypatch, "glm")
    live_settings(monkeypatch, "gemini")
    monkeypatch.setenv("GLM_CA_BUNDLE", str(ca))
    monkeypatch.setenv("SSL_CERT_FILE", "/etc/ssl/global-synthetic.pem")

    glm = config.configured_adapter("glm", bound_roe_digest(), http=JsonHTTP(timeout_seconds=30))
    gemini = config.configured_adapter("gemini", bound_roe_digest(), http=JsonHTTP(timeout_seconds=30))
    assert glm.http.ca_bundle == str(ca)
    assert glm.http.timeout_seconds == 30
    assert gemini.http.ca_bundle is None
    assert os.environ["SSL_CERT_FILE"] == "/etc/ssl/global-synthetic.pem"
