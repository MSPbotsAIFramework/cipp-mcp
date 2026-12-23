"""Read-tool audit, default-off, untested marker, write-once behaviour of the hand-written write tools."""

from __future__ import annotations

import json

import httpx
import pytest

from cipp_mcp import api_client, server
from cipp_mcp.api_client import CippClient, CippCredentials, CippError
from cipp_mcp.generated_tools import explicit, generated
from cipp_mcp.generated_tools.generated_ops import OPS
from cipp_mcp.server import create_mcp_server

BASE = "https://cipp.example.test"
READS = {"cipp_get_list_function_parameters"}
OWN_LIMIT = {"cipp_exec_bitlocker_search", "cipp_exec_universal_search_v2", "cipp_list_cipp_docs"}
DEMOTED = {
    "cipp_get_exec_extension_test", "cipp_tools_get_exec_git_hub_action",
    "cipp_get_list_extension_sync", "cipp_tools_get_list_community_repos",  # free text / URLs possible
}


def test_demoted_tools_are_registered_and_all_classes_are_served():
    assert READS <= {o["name"] for o in OPS if o["cls"] == "read"}
    assert {o["name"] for o in OPS if o["name"] in DEMOTED and o["cls"] == "restricted_read"} == {"cipp_tools_get_exec_git_hub_action"}
    assert {o["name"] for o in OPS if o["name"] in DEMOTED} == DEMOTED
    assert generated.SERVED == ("read", "restricted_read", "write", "high_risk")


@pytest.mark.asyncio
async def test_registered_generated_tools_are_gated_and_marked_untested():
    base = {t.name for t in await create_mcp_server().list_tools()}
    tools = [t for t in await create_mcp_server(check_grant=lambda n: True).list_tools() if t.name not in base]
    assert {t.name for t in tools} == {o["name"] for o in OPS}
    for t in tools:
        assert t.meta["requiresExplicitGrant"] is True
        assert "[not yet tested with a live account]" in t.description


def test_withheld_fields_are_dropped_at_any_depth():
    data = {
        "Name": "x", "Password": "p", "apiToken": "t", "UnitCost": 3, "cost_centre": "cc", "WebUrl": "u",
        "nested": [{"Email": "a@b", "PhoneNumber": "1", "CustomFields": [1], "taxRate": 2, "id": 1}],
    }
    out = generated.slim(data)
    assert out == {"Name": "x", "cost_centre": "cc", "nested": [{"taxRate": 2, "id": 1}]}


def test_tool_list_is_small():
    names = {o["name"] for o in OPS}
    assert len(names) == len(OPS)


@pytest.mark.asyncio
async def test_gated_tool_answers_like_unknown_without_header():
    mcp = create_mcp_server(check_grant=explicit.opened)
    handler = mcp._mcp_server.request_handlers
    from mcp import types

    async def call(name):
        req = types.CallToolRequest(method="tools/call", params=types.CallToolRequestParams(name=name, arguments={}))
        res = await handler[types.CallToolRequest](req)
        return res.root.content[0].text, res.root.isError

    gated = await call("cipp_get_list_function_parameters")
    missing = await call("cipp_nonexistent_tool")
    assert gated[1] and missing[1]
    assert gated[0].replace("cipp_get_list_function_parameters", "X") == missing[0].replace("cipp_nonexistent_tool", "X")
    for cls in ("read", "restricted_read", "write", "high_risk"):
        name = next(o["name"] for o in OPS if o["cls"] == cls)
        out = await call(name)
        assert out[1] and out[0].replace(name, "X") == missing[0].replace("cipp_nonexistent_tool", "X"), cls
    demoted = await call("cipp_get_exec_extension_test")
    assert demoted[1] and "Unknown tool" in demoted[0]


# ---- write-once behaviour of the hand-written write tools -------------------------------------------------------


@pytest.fixture
def ctx(monkeypatch):
    token = server._credentials_var.set(CippCredentials(base_url=BASE, api_key="key-1"))

    async def _no_sleep(*_a, **_k):
        return None

    monkeypatch.setattr(api_client.asyncio, "sleep", _no_sleep)
    yield
    server._credentials_var.reset(token)
    monkeypatch.setattr(api_client, "_shared_http_client", None)


async def _write(monkeypatch, reply):
    seen = []

    def handler(request):
        seen.append(request)
        return reply

    monkeypatch.setattr(api_client, "_shared_http_client", httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    client = CippClient(CippCredentials(base_url=BASE, api_key="k"))
    try:
        await client.post("ExecResetMFA", {"ID": "u"})
    except CippError as e:
        return seen, json.loads(e.to_envelope())["error"]
    return seen, None


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [500, 502, 503])
async def test_write_5xx_sent_once_and_says_may_have_executed(ctx, monkeypatch, status):
    seen, err = await _write(monkeypatch, httpx.Response(status, text="boom"))
    assert len(seen) == 1
    assert "may have executed" in err["message"] and err["retryable"] is False


@pytest.mark.asyncio
async def test_write_redirect_not_followed(ctx, monkeypatch):
    seen, err = await _write(monkeypatch, httpx.Response(302, headers={"Location": "https://evil.test/x"}))
    assert len(seen) == 1
    assert "may have executed" in err["message"] and err["retryable"] is False


@pytest.mark.asyncio
async def test_write_429_is_not_executed_and_retryable(ctx, monkeypatch):
    seen, err = await _write(monkeypatch, httpx.Response(429))
    assert "Not executed" in err["message"] and err["retryable"] is True and err["code"] == "rate_limited"


@pytest.mark.asyncio
async def test_write_4xx_shows_vendor_reason(ctx, monkeypatch):
    seen, err = await _write(monkeypatch, httpx.Response(400, json={"Results": "User not found"}))
    assert len(seen) == 1
    assert "User not found" in err["message"] and "may have executed" not in err["message"]


@pytest.mark.asyncio
async def test_write_timeout_sent_once_may_have_executed(ctx, monkeypatch):
    seen = []

    def handler(request):
        seen.append(request)
        raise httpx.ReadTimeout("slow")

    monkeypatch.setattr(api_client, "_shared_http_client", httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with pytest.raises(CippError) as e:
        await CippClient(CippCredentials(base_url=BASE, api_key="k")).post("ExecResetMFA", {})
    assert len(seen) == 1
    assert "may have executed" in json.loads(e.value.to_envelope())["error"]["message"]


@pytest.mark.asyncio
async def test_read_5xx_message_unchanged(ctx, monkeypatch):
    monkeypatch.setattr(api_client, "_shared_http_client", httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(500))))
    with pytest.raises(CippError) as e:
        await CippClient(CippCredentials(base_url=BASE, api_key="k")).get("ListUsers")
    err = json.loads(e.value.to_envelope())["error"]
    assert "may have executed" not in err["message"] and err["retryable"] is True


# ---- round 2 -----------------------------------------------------------------------------------------------------


def test_drop_pattern_real_key_shapes():
    drop = [
        "emailList", "email_list", "otherMails", "proxyAddresses", "primarySmtpAddress", "businessPhones", "userPrincipalName",
        "customProperties", "scriptOutput", "logs", "output", "body", "notes", "comments", "extension_attributes",
        "onPremisesExtensionAttributes", "partnerUrl", "webUrl", "externalLink", "apiKey", "clientSecret", "accessToken",
        "unitCost", "hourlyRate", "billRate", "commandLine", "mobilePhone", "userName", "mail", "bodyPreview",
    ]
    data = {k: "x" for k in drop} | {"id": 1}
    assert generated.slim(data) == {"id": 1}
    assert generated.slim({"a": [{"Value": 1, "otherMails": ["q"]}], "n": {"proxyAddresses": ["p"], "ok": 2}}) == {
        "a": [{"Value": 1}], "n": {"ok": 2}}


def test_drop_pattern_keeps_harmless_keys():
    keep = {"description": "d", "displayName": "n", "cost_centre": "c", "costCentreId": 1, "currency": "USD", "exchangeRate": 1.1,
            "taxRate": 2, "id": "i", "name": "n", "state": "on", "createdDateTime": "t", "accountEnabled": True}
    assert generated.slim(keep) == keep


def test_drop_pattern_name_value_pairs():
    out = generated.slim({"attrs": [{"name": "Custom_Field", "value": "v"}, {"name": "title", "value": "t"}]})
    assert out == {"attrs": [{"name": "Custom_Field"}, {"name": "title", "value": "t"}]}


@pytest.mark.asyncio
@pytest.mark.parametrize("method,status", [("POST", 429), ("GET", 429)])
async def test_write_429_not_resent(ctx, monkeypatch, method, status):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(429, headers={"Retry-After": "0"})

    monkeypatch.setattr(api_client, "_shared_http_client", httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    client = CippClient(CippCredentials(base_url=BASE, api_key="k"))
    with pytest.raises(CippError) as e:
        await client.request(method, "ExecExtensionSync", body={} if method == "POST" else None, replay=method == "POST")
    assert len(seen) == 1
    err = json.loads(e.value.to_envelope())["error"]
    assert "Not executed" in err["message"] and err["retryable"] is True


@pytest.mark.asyncio
async def test_read_429_may_still_retry(ctx, monkeypatch):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(429) if len(seen) == 1 else httpx.Response(200, json={"a": 1})

    monkeypatch.setattr(api_client, "_shared_http_client", httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    assert await CippClient(CippCredentials(base_url=BASE, api_key="k")).get("ListUsers") == {"a": 1}
    assert len(seen) == 2


@pytest.mark.asyncio
async def test_read_redirect_not_retryable(ctx, monkeypatch):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(302, headers={"Location": "https://evil.test/x"})

    monkeypatch.setattr(api_client, "_shared_http_client", httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with pytest.raises(CippError) as e:
        await CippClient(CippCredentials(base_url=BASE, api_key="k")).get("ListUsers")
    assert len(seen) == 1
    assert json.loads(e.value.to_envelope())["error"]["retryable"] is False


def _op():
    return {o["name"]: o for o in OPS}["cipp_get_list_function_parameters"]


def test_reads_have_local_limit_offset():
    from cipp_mcp.generated_tools import generated_review

    for o in OPS:
        if o["cls"] in ("read", "restricted_read"):
            loc = {p["py"]: p for p in o["params"]}
            assert ("offset" not in loc) if o["name"] in OWN_LIMIT else loc["offset"]["local"]  # a vendor limit pages upstream
            assert loc["limit"].get("local") or o["name"] in OWN_LIMIT  # the vendor's own limit wins
    generated_review.apply()
    assert [p["py"] for p in _op()["params"]].count("limit") == 1


def test_shape_pages_lists_and_says_how_to_continue():
    from cipp_mcp.generated_tools.generated_review import shape

    rows = [{"id": i} for i in range(120)]
    first = json.loads(shape(_op(), {}, rows))
    assert first["count"] == 50 and first["truncated"] and "offset=50" in first["next"]
    second = json.loads(shape(_op(), {"offset": 50, "limit": 10}, rows))
    assert [r["id"] for r in second["items"]] == list(range(50, 60)) and "offset=60" in second["next"]
    last = json.loads(shape(_op(), {"offset": 110}, rows))
    assert last["count"] == 10 and "next" not in last
    assert shape(_op(), {}, rows[:5]) is None


def test_shape_cut_dict_replies_say_what_to_do():
    from cipp_mcp.generated_tools.generated_review import shape

    nested = json.loads(shape(_op(), {}, {"items": [{"id": i} for i in range(80)]}))
    assert "narrow" in nested["next"] and nested["items"][-1]["_truncated"].startswith("30 more items omitted")
    big = json.loads(shape(_op(), {}, {"a": "x" * 500, "b": ["y" * 500] * 49}))
    assert big["truncated"] is True and "narrow" in big["next"]


@pytest.mark.asyncio
async def test_limit_is_never_sent_upstream(monkeypatch):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json=[{"id": i} for i in range(70)])

    monkeypatch.setattr(api_client, "_shared_http_client", httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    token = server._credentials_var.set(CippCredentials(base_url=BASE, api_key="k"))
    try:
        mcp = create_mcp_server(check_grant=lambda n: True)
        res = await mcp.call_tool("cipp_get_list_function_parameters", {"module": "CIPPCore", "limit": 5, "offset": 2})
    finally:
        server._credentials_var.reset(token)
        monkeypatch.setattr(api_client, "_shared_http_client", None)
    text = res[0][0].text if isinstance(res, tuple) else res[0].text
    data = json.loads(text)
    assert data["count"] == 5 and "offset=7" in data["next"]
    assert "limit" not in str(seen[0].url) and "offset" not in str(seen[0].url)


@pytest.mark.asyncio
async def test_write_non_json_200_is_unknown_outcome(ctx, monkeypatch):
    seen, err = await _write(monkeypatch, httpx.Response(200, headers={"content-type": "text/html"}, text="<html>login</html>"))
    assert len(seen) == 1
    assert "may have executed" in err["message"] and err["retryable"] is False


@pytest.mark.asyncio
async def test_read_non_json_200_still_returns_raw_response(ctx, monkeypatch):
    reply = httpx.Response(200, headers={"content-type": "text/html"}, text="<html>x</html>")
    monkeypatch.setattr(api_client, "_shared_http_client", httpx.AsyncClient(transport=httpx.MockTransport(lambda r: reply)))
    data = await CippClient(CippCredentials(base_url=BASE, api_key="k")).get("ListUsers")
    assert data == {"raw_response": "<html>x</html>"}
