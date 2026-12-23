"""Wiring tests for the spec-generated tools on the real server object: default-off, grant gating,
confirm for changes, writes never replayed, bearer and /api URL from the request context."""

from __future__ import annotations

import json

import httpx
import pytest

from cipp_mcp import api_client, server
from cipp_mcp.api_client import CippCredentials
from cipp_mcp.generated_tools.generated_ops import OPS
from cipp_mcp.server import create_mcp_server
from cipp_mcp.generated_tools import generated

BASE = "https://cipp.example.test"


@pytest.fixture(autouse=True)
def _all_classes(monkeypatch):
    """These tests cover every operation class; production serves reads only (generated.SERVED)."""
    kw = dict(generated.register.__kwdefaults__)
    kw["served"] = ("read", "restricted_read", "write", "high_risk")
    monkeypatch.setattr(generated.register, "__kwdefaults__", kw)


@pytest.fixture(autouse=True)
def _ctx(monkeypatch):
    token = server._credentials_var.set(CippCredentials(base_url=BASE, api_key="key-1"))

    async def _no_sleep(*_a, **_k):
        return None

    monkeypatch.setattr(api_client.asyncio, "sleep", _no_sleep)
    yield
    server._credentials_var.reset(token)
    monkeypatch.setattr(api_client, "_shared_http_client", None)


def _transport(monkeypatch, handler):
    monkeypatch.setattr(api_client, "_shared_http_client", httpx.AsyncClient(transport=httpx.MockTransport(handler)))


async def _call(mcp, name, args):
    res = await mcp.call_tool(name, args)
    content = res[0] if isinstance(res, tuple) else res
    return json.loads(content[0].text)


@pytest.mark.asyncio
async def test_default_registers_no_generated_tool_and_grant_registers_all():
    base = {t.name for t in await create_mcp_server().list_tools()}
    granted = await create_mcp_server(check_grant=lambda n: True).list_tools()
    gen = [t for t in granted if t.name not in base]
    assert len(gen) == len(OPS) == 32
    assert all(t.meta["requiresExplicitGrant"] is True for t in gen)
    assert {o["name"] for o in OPS}.isdisjoint(base)  # hand-written tools are untouched


@pytest.mark.asyncio
async def test_denied_grant_does_not_call_vendor(monkeypatch):
    calls = []
    _transport(monkeypatch, lambda r: calls.append(r) or httpx.Response(200, json={}))
    mcp = create_mcp_server(check_grant=lambda n: False)
    out = await _call(mcp, "cipp_get_list_function_parameters", {"module": "CIPPCore"})
    assert out["error"]["code"] == "unauthorized" and calls == []
    out = await _call(mcp, "cipp_post_remove_scheduled_item", {"body": {"id": "x"}, "confirm": True})
    assert out["error"]["code"] == "unauthorized" and calls == []


@pytest.mark.asyncio
async def test_read_url_bearer_and_trimmed_result(monkeypatch):
    seen = {}

    def handler(request):
        seen["url"], seen["auth"] = request.url, request.headers["authorization"]
        return httpx.Response(200, json={"Results": [{"Name": "a", "Empty": None, "Blank": ""}]})

    _transport(monkeypatch, handler)
    mcp = create_mcp_server(check_grant=lambda n: True)
    out = await _call(mcp, "cipp_get_list_function_parameters", {"module": "CIPPCore"})
    assert seen["url"].path == "/api/ListFunctionParameters" and seen["url"].params["Module"] == "CIPPCore"
    assert seen["auth"] == "Bearer key-1" and out == {"Results": [{"Name": "a"}]}


@pytest.mark.asyncio
async def test_write_needs_confirm_and_is_not_replayed_after_5xx(monkeypatch):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(503, json={"message": "x"})

    _transport(monkeypatch, handler)
    mcp = create_mcp_server(check_grant=lambda n: True)
    args = {"body": {"id": "row1"}}
    assert (await _call(mcp, "cipp_post_remove_scheduled_item", args))["error"]["code"] == "invalid_argument"
    assert calls == []
    out = await _call(mcp, "cipp_post_remove_scheduled_item", {**args, "confirm": True})
    assert len(calls) == 1 and out["error"]["code"] == "upstream_error" and out["error"]["retryable"] is False
    assert calls[0].method == "POST" and calls[0].url.path == "/api/RemoveScheduledItem"
    assert json.loads(calls[0].content) == {"id": "row1"}


@pytest.mark.asyncio
async def test_state_changing_get_is_not_replayed_after_5xx(monkeypatch):
    calls = []
    _transport(monkeypatch, lambda r: calls.append(r) or httpx.Response(502, json={"message": "x"}))
    mcp = create_mcp_server(check_grant=lambda n: True)
    out = await _call(mcp, "cipp_get_exec_extension_sync", {"extension": "HaloPSA", "confirm": True})
    assert len(calls) == 1 and out["error"]["http_status"] == 502


@pytest.mark.asyncio
async def test_write_sent_once_on_429_and_read_retried_on_5xx(monkeypatch):
    seq = {"w": [429, 200], "r": [502, 200]}  # the second write reply must stay unused

    def handler(request):
        st = seq["w" if request.method == "POST" else "r"].pop(0)
        return httpx.Response(st, headers={"Retry-After": "0"}, json={"Results": "ok"} if st == 200 else {"message": "x"})

    _transport(monkeypatch, handler)
    mcp = create_mcp_server(check_grant=lambda n: True)
    out = await _call(mcp, "cipp_post_exec_run_backup", {"confirm": True})
    assert out["error"]["retryable"] is True and "Not executed" in out["error"]["message"]
    await _call(mcp, "cipp_get_list_function_parameters", {"module": "CIPPCore"})
    assert seq == {"w": [200], "r": []}


@pytest.mark.asyncio
async def test_bad_base_url_never_reaches_the_network(monkeypatch):
    calls = []
    _transport(monkeypatch, lambda r: calls.append(r) or httpx.Response(200, json={}))
    server._credentials_var.set(
        CippCredentials(base_url="https://invalid.example.com", api_key="k", header_error="X-Base-Url and X-Token-Url must be https URLs")
    )
    mcp = create_mcp_server(check_grant=lambda n: True)
    out = await _call(mcp, "cipp_get_list_function_parameters", {"module": "CIPPCore"})
    assert out["error"]["code"] == "invalid_argument" and calls == []


@pytest.mark.asyncio
async def test_no_credentials_reports_not_configured():
    server._credentials_var.set(None)
    mcp = create_mcp_server(check_grant=lambda n: True)
    assert (await _call(mcp, "cipp_get_list_function_parameters", {"module": "CIPPCore"}))["error"]["code"] == "not_configured"
