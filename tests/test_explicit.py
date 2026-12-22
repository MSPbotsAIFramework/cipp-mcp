# Copyright 2026 MSPbots.ai
# SPDX-License-Identifier: Apache-2.0
"""Generated tools ship switched off: listed and run only for requests that carry the explicit header.

Everything is offline: httpx.AsyncClient.send is replaced, nothing reaches CIPP.
"""
import json

import httpx
import pytest
from starlette.testclient import TestClient

from cipp_mcp import __main__ as entry
from cipp_mcp import api_client
from cipp_mcp.__main__ import build_http_app
from cipp_mcp.config import Settings
from cipp_mcp.generated_tools import explicit
from cipp_mcp.generated_tools.generated_ops import OPS
from cipp_mcp.server import create_mcp_server

OPEN = {explicit.HEADER: "1"}
CREDS = {"X-Base-Url": "https://cipp.example.test", "X-Api-Key": "k"}


def _result(response):
    if response.headers["content-type"].startswith("text/event-stream"):  # the transport answers as one SSE message
        data = [line[6:] for line in response.text.splitlines() if line.startswith("data: ")]
        return json.loads(data[-1])["result"]
    return response.json()["result"]


@pytest.fixture
def rpc(monkeypatch):
    sent = []

    async def send(client, request, **kw):
        sent.append(request)
        return httpx.Response(200, json={"ok": True, "items": [], "data": [], "entries": [], "records": []}, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    monkeypatch.setattr(api_client, "_shared_http_client", None)
    with TestClient(build_http_app(create_mcp_server(Settings(), check_grant=explicit.opened))) as client:

        def call(method, params=None, headers=None):
            r = client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
                headers={"Accept": "application/json, text/event-stream", **CREDS, **(headers or {})},
            )
            assert r.status_code == 200, r.text
            return _result(r)

        call.sent = sent
        yield call


@pytest.fixture
def before(monkeypatch):
    """The same server as it was before the switch: built without check_grant."""
    async def send(client, request, **kw):
        return httpx.Response(200, json={"ok": True, "items": [], "data": [], "entries": [], "records": []}, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    monkeypatch.setattr(api_client, "_shared_http_client", None)
    with TestClient(build_http_app(create_mcp_server(Settings()))) as client:
        r = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            headers={"Accept": "application/json, text/event-stream", **CREDS},
        )
        assert r.status_code == 200, r.text
        yield {t["name"]: t for t in _result(r)["tools"]}


def tools(result):
    return {t["name"]: t for t in result["tools"]}


def _served(cls):
    return [op["name"] for op in OPS if op["cls"] == cls]


def _args(op):
    vals = {"string": "v1", "integer": 7, "number": 1.5, "boolean": True, "object": {}}
    args = {p["py"]: ([vals.get(p["item"], "v1")] if p["type"] == "array" else p["enum"][0] if p.get("enum") else vals.get(p["type"], "v1"))
            for p in op["params"] if p["req"]}
    if op.get("body") and op["body"].get("req"):
        args["body"] = {}
    return args


def test_listed_only_with_the_header(rpc, before):
    plain = tools(rpc("tools/list"))
    opened = tools(rpc("tools/list", headers=OPEN))
    assert plain == before  # without the header: exactly the tools there were before, listed identically
    new = set(opened) - set(plain)
    assert new == set(_served("read")) and new
    assert all(opened[n]["_meta"][explicit.MARK] is True for n in new)
    assert {n: opened[n] for n in plain} == plain
    assert set(tools(rpc("tools/list"))) == set(plain)


def test_a_new_tool_is_refused_without_the_header(rpc):
    op = next(o for o in OPS if o["cls"] == "read")
    refused = rpc("tools/call", {"name": op["name"], "arguments": _args(op)})
    assert refused["isError"] and "Unknown tool" in refused["content"][0]["text"]
    assert not rpc.sent  # nothing went to the vendor


def test_a_new_tool_runs_with_the_header(rpc):
    op = next(o for o in OPS if o["cls"] == "read")
    result = rpc("tools/call", {"name": op["name"], "arguments": _args(op)}, OPEN)
    assert not result.get("isError"), result
    assert len([r for r in rpc.sent if r.url.path != "/oauth2/token"]) == 1


@pytest.mark.parametrize("cls", ["write", "high_risk", "restricted_read"])
def test_the_header_does_not_open_writes_or_restricted_reads(rpc, cls):
    names = _served(cls)
    if not names:
        pytest.skip(f"no {cls} operations in this vendor")
    assert not set(names) & set(tools(rpc("tools/list", headers=OPEN)))
    for name in names:
        assert rpc("tools/call", {"name": name, "arguments": {"confirm": True}}, OPEN)["isError"]
    assert not rpc.sent

def test_production_entry_passes_the_gate(monkeypatch):
    seen = {}

    def fake(settings, check_grant=None):
        seen["check_grant"] = check_grant
        return object()

    monkeypatch.setattr(entry, "create_mcp_server", fake)
    monkeypatch.setattr(entry, "build_http_app", lambda mcp: object())
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    entry.main()
    assert seen["check_grant"] is explicit.opened

