"""Regression tests: secret tools return values whole, Results-wrapped lists page, withheld keys, SECRET_TOOLS and risk classes."""
from __future__ import annotations

import json

import httpx
import pytest

from cipp_mcp.generated_tools.generated_ops import OPS, SECRET_TOOLS

from test_generated_all_classes import BY, SECRET_START, _args, _call, _ctx, _transport, listed, mcp  # noqa: F401

LONG = "K" * 1300


# ---- 1. secret tool: whole values, never paged ----------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [{}, {"offset": 1}, {"limit": 1}])
async def test_secret_tool_top_level_list_is_whole(monkeypatch, mcp, extra):
    name = "cipp_exec_get_recovery_key"
    rows = [{"id": i, "password": LONG + str(i), "value": LONG + "v" + str(i)} for i in range(3)]
    _transport(monkeypatch, lambda r: httpx.Response(200, json=rows))
    args = {**_args(BY[name])}
    text = json.dumps(await _call(mcp, name, args))
    for i in range(3):
        assert LONG + str(i) in text and LONG + "v" + str(i) in text
    assert '"password"' in text and '"value"' in text


@pytest.mark.asyncio
async def test_secret_tool_more_than_50_rows_whole(monkeypatch, mcp):
    name = "cipp_exec_get_recovery_key"
    rows = [{"id": i, "password": (LONG if i % 10 == 0 or i == 59 else "s") + str(i)} for i in range(60)]  # < MAX_CHARS in total
    _transport(monkeypatch, lambda r: httpx.Response(200, json=rows))
    out = await _call(mcp, name, _args(BY[name]))
    # values are whole and the rows page with an offset the caller can follow
    assert len(out["items"]) == 50 and out["items"][0]["password"] == LONG + "0" and out["items"][10]["password"] == LONG + "10"
    assert "offset=50" in out["next"]


# ---- 2. Results-wrapped list pages ----------------------------------------------------------------------------------


def _plain_read():
    return next(o for o in OPS if o["cls"] == "read" and o["method"] == "GET" and o["name"] not in SECRET_TOOLS
                and not any(p["req"] for p in o["params"]) and not (o["body"] and o["body"]["req"]))


@pytest.mark.asyncio
async def test_results_wrapped_list_pages(monkeypatch, mcp):
    name = _plain_read()["name"]
    data = {"Results": [{"id": i} for i in range(130)], "Metadata": {"tenant": "t1"}}
    _transport(monkeypatch, lambda r: httpx.Response(200, json=data))
    first = await _call(mcp, name)
    assert first["count"] == 50 and len(first["items"]) == 50 and first["truncated"]
    assert "offset=50" in first["next"]
    assert first["Metadata"] == {"tenant": "t1"}
    second = await _call(mcp, name, {"offset": 50})
    assert [r["id"] for r in second["items"]][:3] == [50, 51, 52]
    assert second["Metadata"] == {"tenant": "t1"} and "offset=100" in second["next"]


# ---- 3. withheld keys -----------------------------------------------------------------------------------------------

WITHHELD = ["temporaryAccessPass", "recoveryKey", "bitlockerKey", "passcode", "unlockPin", "activationLockBypassCode",
            "copyField", "resultText", "webhookAuthPassword"]


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["cipp_list_devices", "cipp_list_graph_request"])
async def test_non_secret_tools_withhold_keys(monkeypatch, mcp, name):
    assert name not in SECRET_TOOLS
    data = [{"id": 1, **{k: "SECRETVALUE" for k in WITHHELD}}]
    _transport(monkeypatch, lambda r: httpx.Response(200, json=data))
    text = json.dumps(await _call(mcp, name, _args(BY[name])))
    assert "SECRETVALUE" not in text
    for k in WITHHELD:
        assert k not in text, k


@pytest.mark.asyncio
async def test_secret_tools_return_those_keys(monkeypatch, mcp):
    name = "cipp_exec_get_recovery_key"
    data = {"id": 1, **{k: "SECRETVALUE" for k in WITHHELD}}
    _transport(monkeypatch, lambda r: httpx.Response(200, json=data))
    out = await _call(mcp, name, _args(BY[name]))
    for k in WITHHELD:
        assert out.get(k) == "SECRETVALUE", k


# ---- 4. SECRET_TOOLS ------------------------------------------------------------------------------------------------

NEW_SECRET = ["cipp_add_user", "cipp_add_user_bulk", "cipp_exec_jit_admin", "cipp_exec_onboard_user",
              "cipp_exec_device_passcode_action", "cipp_exec_assign_ap_device", "cipp_exec_unassign_ap_device",
              "cipp_exec_list_app_id", "cipp_list_ap_devices", "cipp_list_notification_config"]


@pytest.mark.asyncio
@pytest.mark.parametrize("name", NEW_SECRET)
async def test_new_secret_tools(listed, name):
    assert name in SECRET_TOOLS
    assert BY[name]["cls"] in ("restricted_read", "high_risk")
    assert listed[name].description.count(SECRET_START) == 1


# ---- 5. high-risk and destructive -----------------------------------------------------------------------------------

HIGH_RISK = ["exec_app_approval_template", "exec_app_permission_template", "exec_audit_log_search", "exec_share_point_access_report",
             "exec_diagnostics_presets", "exec_graph_explorer_preset", "exec_report_font", "exec_named_location",
             "exec_gdap_role_template", "exec_dns_config", "exec_edit_ca_policy_full", "edit_intune_script", "exec_edit_template",
             "exec_create_app_template", "exec_enable_archive", "exec_set_litigation_hold", "exec_send_org_message",
             "exec_nhi_release", "exec_log_retention_config", "exec_backup_retention_config", "exec_start_managed_folder_assistant"]


@pytest.mark.asyncio
@pytest.mark.parametrize("short", HIGH_RISK)
async def test_high_risk_and_destructive(listed, short):
    name = "cipp_" + short
    assert BY[name]["cls"] == "high_risk"
    assert listed[name].annotations.destructiveHint is True
