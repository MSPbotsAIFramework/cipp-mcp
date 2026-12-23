"""Rules every generated tool follows, whatever its class: no confirm, change outcomes, annotations, secret handling, paging.

Offline: the vendor is an httpx.MockTransport.
"""
from __future__ import annotations

import json
import re

import httpx
import pytest

from cipp_mcp import api_client, server
from cipp_mcp.api_client import CippCredentials
from cipp_mcp.generated_tools import generated
from cipp_mcp.generated_tools.generated_ops import EFFECTS, OPS, SECRET_TOOLS
from cipp_mcp.server import create_mcp_server

BASE = "https://cipp.example.test"
BY = {o["name"]: o for o in OPS}
CHANGING = ("write", "high_risk")
SECRET_START = "Returns a password / secret in plain text"
UNTESTED = "[not yet tested with a live account]"


@pytest.fixture(autouse=True)
def _ctx(monkeypatch):
    token = server._credentials_var.set(CippCredentials(base_url=BASE, api_key="key-1"))

    async def _no_sleep(*_a, **_k):
        return None

    monkeypatch.setattr(api_client.asyncio, "sleep", _no_sleep)
    yield
    server._credentials_var.reset(token)
    monkeypatch.setattr(api_client, "_shared_http_client", None)


@pytest.fixture(scope="module")
def mcp():
    return create_mcp_server(check_grant=lambda n: True)


@pytest.fixture(scope="module")
def listed(mcp):
    import asyncio

    return {t.name: t for t in asyncio.run(mcp.list_tools())}


def _transport(monkeypatch, handler):
    monkeypatch.setattr(api_client, "_shared_http_client", httpx.AsyncClient(transport=httpx.MockTransport(handler)))


async def _call(mcp, name, args=None):
    res = await mcp.call_tool(name, args or {})
    content = res[0] if isinstance(res, tuple) else res
    return json.loads(content[0].text)


def _simple(cls, method=None):
    """First operation of the class that needs no argument."""
    return next(o for o in OPS if o["cls"] == cls and (method is None or o["method"] == method)
                and not any(p["req"] for p in o["params"]) and not (o["body"] and o["body"]["req"]))


# ---- registry shape --------------------------------------------------------------------------------------------------


def test_names_are_unique_and_params_valid():
    assert len({o["name"] for o in OPS}) == len(OPS) == 896
    ident = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
    for o in OPS:
        py = [p["py"] for p in o["params"]]
        assert len(py) == len(set(py)), o["name"]
        assert all(ident.match(n) for n in py), o["name"]
        assert "confirm" not in py and "body" not in py, o["name"]


@pytest.mark.asyncio
async def test_no_tool_has_a_confirm_parameter_and_names_are_unique(mcp):
    tools = await mcp.list_tools()
    assert len({t.name for t in tools}) == len(tools)
    for t in tools:
        props = t.inputSchema.get("properties", {})
        assert "confirm" not in props and "confirm" not in t.inputSchema.get("required", []), t.name
        assert all(re.match(r"^[A-Za-z0-9_.-]{1,64}$", k) for k in props), t.name
        assert set(t.inputSchema.get("required", [])) <= set(props), t.name


@pytest.mark.asyncio
async def test_annotations_per_class(listed):
    for o in OPS:
        a = listed[o["name"]].annotations
        if o["cls"] in ("read", "restricted_read"):
            assert a.readOnlyHint is True and a.destructiveHint is False, o["name"]
        else:
            assert a.readOnlyHint is False, o["name"]
            if o["cls"] == "high_risk" or o["method"] == "DELETE":
                assert a.destructiveHint is True, o["name"]
        assert listed[o["name"]].meta["requiresExplicitGrant"] is True


@pytest.mark.asyncio
async def test_descriptions(listed):
    assert SECRET_TOOLS and set(SECRET_TOOLS) <= set(BY)
    for o in OPS:
        d = listed[o["name"]].description
        assert UNTESTED in d, o["name"]
        if o["name"] in SECRET_TOOLS:
            assert d.startswith(SECRET_START), o["name"]
        else:
            assert SECRET_START not in d, o["name"]
        if o["cls"] in CHANGING:
            assert EFFECTS.get(o["name"]), o["name"]
            assert EFFECTS[o["name"]] in d
    assert {BY[n]["cls"] for n in SECRET_TOOLS} <= {"restricted_read", "high_risk"}


def test_nothing_is_withheld_from_registration():
    assert not generated.NEVER_SERVED and not generated.EXCLUDED


# ---- change tools: sent once, outcome as it is known ---------------------------------------------------------------


CHANGE_OPS = [_simple("write", "POST"), _simple("high_risk", "POST")]
for _m in ("GET", "DELETE", "PUT"):
    try:
        CHANGE_OPS.append(_simple("write", _m))
    except StopIteration:
        pass
IDS = [f'{o["cls"]}-{o["method"]}' for o in CHANGE_OPS]
UNKNOWN_REPLIES = {
    "500": lambda r: httpx.Response(500, text="boom"),
    "502": lambda r: httpx.Response(502, json={"message": "x"}),
    "503": lambda r: httpx.Response(503, headers={"Retry-After": "0"}, text="x"),
    "redirect": lambda r: httpx.Response(302, headers={"Location": "https://evil.test/x"}),
    "empty200": lambda r: httpx.Response(200, content=b""),
    "html200": lambda r: httpx.Response(200, headers={"content-type": "text/html"}, text="<html>login</html>"),
    "timeout": lambda r: (_ for _ in ()).throw(httpx.ReadTimeout("slow")),
    "disconnect": lambda r: (_ for _ in ()).throw(httpx.RemoteProtocolError("closed")),
    "connect": lambda r: (_ for _ in ()).throw(httpx.ConnectError("down")),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("op", CHANGE_OPS, ids=IDS)
@pytest.mark.parametrize("kind", sorted(UNKNOWN_REPLIES))
async def test_change_with_unknown_outcome(monkeypatch, mcp, op, kind):
    seen = []

    def handler(request):
        seen.append(request)
        return UNKNOWN_REPLIES[kind](request)

    _transport(monkeypatch, handler)
    out = await _call(mcp, op["name"])
    err = out["error"]
    assert len(seen) == 1, "a change is sent once"  # no retry, no redirect follow
    assert "Result unknown" in err["message"] and "may already have been carried out" in err["message"]
    assert err["retryable"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("op", CHANGE_OPS, ids=IDS)
async def test_change_429_is_not_carried_out_and_retryable(monkeypatch, mcp, op):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(429, headers={"Retry-After": "0"})

    _transport(monkeypatch, handler)
    err = (await _call(mcp, op["name"]))["error"]
    assert len(seen) == 1
    assert "Not carried out" in err["message"] or "not carried out" in err["message"].lower()
    assert err["retryable"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("op", CHANGE_OPS, ids=IDS)
@pytest.mark.parametrize("status", [400, 403, 404, 409, 422])
async def test_change_4xx_gives_the_vendor_reason(monkeypatch, mcp, op, status):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(status, json={"Results": "Reason from CIPP: tenant is not onboarded"})

    _transport(monkeypatch, handler)
    err = (await _call(mcp, op["name"]))["error"]
    assert len(seen) == 1
    assert "tenant is not onboarded" in err["message"] and "may already" not in err["message"]
    assert err["retryable"] is False and err["http_status"] == status


@pytest.mark.asyncio
@pytest.mark.parametrize("op", CHANGE_OPS, ids=IDS)
async def test_change_needs_no_confirm_and_success_is_reported(monkeypatch, mcp, op):
    seen = []
    _transport(monkeypatch, lambda r: seen.append(r) or httpx.Response(200, json={"Results": "Done"}))
    out = await _call(mcp, op["name"])
    assert "error" not in out and len(seen) == 1


# ---- secrets -----------------------------------------------------------------------------------------------------------


def _args(op):
    vals = {"string": "v1", "integer": 7, "number": 1.5, "boolean": True, "object": {}}
    args = {p["py"]: ([vals.get(p["item"], "v1")] if p["type"] == "array" else p["enum"][0] if p.get("enum") else vals.get(p["type"], "v1"))
            for p in op["params"] if p["req"]}
    if op.get("body") and op["body"].get("req"):
        args["body"] = {}
    return args


@pytest.mark.asyncio
async def test_secret_output_is_whole_and_only_in_secret_tools(monkeypatch, mcp):
    long = "S" * 3000
    data = {"id": 1, "password": long, "clientSecret": long, "accessToken": long, "note": "n" * 700}
    _transport(monkeypatch, lambda r: httpx.Response(200, json=data))
    plain = [o for o in OPS if o["name"] not in SECRET_TOOLS and o["cls"] in ("read", "restricted_read")][:6]
    for o in plain:
        text = json.dumps(await _call(mcp, o["name"], _args(o)))
        assert long[:50] not in text and "password" not in text.lower(), o["name"]
    for name in sorted(SECRET_TOOLS):
        out = await _call(mcp, name, _args(BY[name]))
        text = json.dumps(out)
        assert long in text, name  # not cut at the 600-character string cap
        assert "truncated" not in out, name


@pytest.mark.asyncio
async def test_a_change_tool_that_is_not_secret_drops_secret_fields(monkeypatch, mcp):
    op = next(o for o in OPS if o["cls"] in CHANGING and o["name"] not in SECRET_TOOLS and not any(p["req"] for p in o["params"])
              and not (o["body"] and o["body"]["req"]))
    _transport(monkeypatch, lambda r: httpx.Response(200, json={"Results": "ok", "password": "hunter2", "apiToken": "tok"}))
    text = json.dumps(await _call(mcp, op["name"]))
    assert "hunter2" not in text and "tok" not in text.replace("token", "") and "ok" in text


@pytest.mark.asyncio
async def test_secret_never_reaches_an_error_message(monkeypatch, mcp):
    name = "cipp_exec_reset_pass"
    assert name in SECRET_TOOLS
    _transport(monkeypatch, lambda r: httpx.Response(400, json={"Results": "bad request"}))
    out = await _call(mcp, name, _args(BY[name]))
    assert "error" in out and "key-1" not in json.dumps(out)


def test_secret_tools_are_not_capped_but_others_are():
    s = "x" * 5000
    assert s in generated.render({"v": s}, strict=False, cap=False)
    assert s not in generated.render({"v": s})


# ---- paging ----------------------------------------------------------------------------------------------------------


READ_LIKE = [o for o in OPS if o["cls"] in ("read", "restricted_read")]


# the vendor's own `limit` parameter wins there (sent upstream), so shape() does not page those locally
OWN_LIMIT = {"cipp_exec_bitlocker_search", "cipp_exec_universal_search_v2", "cipp_list_cipp_docs"}


def test_reads_and_restricted_reads_have_local_limit_offset():
    for o in READ_LIKE:
        p = {x["py"]: x for x in o["params"]}
        assert p["limit"]["req"] is False, o["name"]
        assert ("offset" not in p) if o["name"] in OWN_LIMIT else p["offset"].get("local"), o["name"]
        assert bool(p["limit"].get("local")) is (o["name"] not in OWN_LIMIT), o["name"]


@pytest.mark.asyncio
@pytest.mark.parametrize("cls", ["read", "restricted_read"])
async def test_list_is_paged_locally_and_says_how_to_continue(monkeypatch, mcp, cls):
    op = next(o for o in OPS if o["cls"] == cls and o["method"] == "GET" and o["name"] not in SECRET_TOOLS
              and not any(p["req"] for p in o["params"]) and not (o["body"] and o["body"]["req"]))
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json=[{"id": i} for i in range(120)])

    _transport(monkeypatch, handler)
    first = await _call(mcp, op["name"])
    assert first["count"] == 50 and first["truncated"] and "offset=50" in first["next"]
    second = await _call(mcp, op["name"], {"limit": 10, "offset": 50})
    assert [r["id"] for r in second["items"]] == list(range(50, 60)) and "offset=60" in second["next"]
    assert all("limit" not in str(r.url) and "offset" not in str(r.url).lower() for r in seen)


@pytest.mark.asyncio
async def test_cut_object_reply_says_how_to_get_the_rest(monkeypatch, mcp):
    op = next(o for o in OPS if o["cls"] == "restricted_read" and o["method"] == "GET" and o["name"] not in SECRET_TOOLS
              and not any(p["req"] for p in o["params"]))
    _transport(monkeypatch, lambda r: httpx.Response(200, json={"rows": [{"id": i} for i in range(80)]}))
    out = await _call(mcp, op["name"])
    assert "narrow" in out["next"] and out["rows"][-1]["_truncated"]
