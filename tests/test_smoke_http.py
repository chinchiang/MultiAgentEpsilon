import httpx
import pytest

from scripts.smoke_http import smoke_checks

SCHEMA = "fixture_abc"


def response(status, body=None, text=None):
    request = httpx.Request("GET", "http://127.0.0.1:18765/")
    if text is not None:
        return httpx.Response(status, text=text, request=request)
    return httpx.Response(status, json=body, request=request)


def passing():
    return {"health": response(200, {"fixture_id": SCHEMA, "ready": True}),
            "logins": [response(200, {"access_token": "a" * 43}), response(200, {"access_token": "b" * 43})],
            "own": response(200, {"value": "alice-private"}),
            "denied": response(404, {"detail": "not found"})}


def test_http_smoke_checks_pass_only_on_the_responses_actually_observed():
    """HTTP smoke 的每項證據都取自實際回應，全部符合時才全為真。

    Every HTTP smoke check is derived from the observed responses and is true only when they all match."""
    assert smoke_checks(SCHEMA, **passing()) == {
        "database_health": True, "real_http_login": True, "owner_read": True, "same_role_other_owner_denied": True}


@pytest.mark.parametrize("field, value, check", [
    ("health", response(200, {"fixture_id": SCHEMA, "ready": False}), "database_health"),
    ("health", response(200, {"fixture_id": "other", "ready": True}), "database_health"),
    ("health", response(503, {"fixture_id": SCHEMA, "ready": True}), "database_health"),
    ("health", response(200, text="not json"), "database_health"),
    ("logins", [response(200, {"access_token": "a" * 43}), response(401, {"detail": "bad"})], "real_http_login"),
    ("logins", [response(200, {"access_token": "a" * 43}), response(200, {"access_token": ""})], "real_http_login"),
    ("logins", [response(200, {"access_token": "a" * 43}), response(200, ["token"])], "real_http_login"),
    ("logins", [], "real_http_login"),
])
def test_http_smoke_records_a_failed_health_or_login_as_false_evidence(field, value, check):
    """資料庫健康或登入不符時，對應證據為假，不再寫死為真。

    A health or login response that does not match makes its check false instead of a hard-coded true."""
    checks = smoke_checks(SCHEMA, **{**passing(), field: value})
    assert checks[check] is False
    assert all(result for name, result in checks.items() if name != check)
