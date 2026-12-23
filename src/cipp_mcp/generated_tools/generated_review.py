"""Paging for the generated reads: local limit/offset (never sent upstream) and a how-to-continue note on every cut."""
import json

from . import generated as g
from .generated_ops import OPS


def _local(py, desc):
    return {"py": py, "wire": py, "loc": "local", "req": False, "type": "integer", "item": None, "enum": None, "csv": False,
            "desc": desc, "local": True}


def apply(ops=OPS):
    """Add local limit/offset to every read. Idempotent."""
    for op in ops:
        if op["cls"] not in ("read", "restricted_read"):
            continue
        have = {p["py"] for p in op["params"]}
        own = {"limit"} & have  # a vendor limit already pages upstream: a local offset would do nothing
        for py, desc in (("limit", "Rows to return from a list (1-50, default 50); applied locally"),
                         ("offset", "Rows of a list to skip; use the offset named in a truncated reply to get the next page")):
            if py not in have and not (py == "offset" and own):
                op["params"].append(_local(py, desc))


def _has_cut(o):
    if isinstance(o, dict):
        return "_truncated" in o or any(_has_cut(v) for v in o.values())
    return isinstance(o, list) and any(_has_cut(v) for v in o)


def _int(v, default):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _dump(o):
    return json.dumps(o, ensure_ascii=False, separators=(",", ":"))


def shape(op, kw, data):
    """Page a list reply locally; for any other cut, say how to continue. None leaves the reply to render()."""
    secret = op["name"] in g.SECRET_TOOLS  # a secret is returned whole: no withholding and no string cut
    keep = {"strict": False, "cap": False} if secret else {}
    have = {p["py"]: p for p in op["params"]}
    wrap = None
    if isinstance(data, dict) and isinstance(data.get("Results"), list) and have.get("limit", {}).get("local"):
        wrap, data = data, data["Results"]  # CIPP wraps lists as {"Results": [...]}: page the list, keep the other keys
    if isinstance(data, list) and have.get("limit", {}).get("local"):
        size = min(max(_int(kw.get("limit"), g.MAX_ITEMS), 1), g.MAX_ITEMS)
        skip = max(_int(kw.get("offset"), 0), 0)
        rows = data[skip:]
        n = min(size, len(rows))
        while True:
            out = {"items": g.slim(rows[:n], **keep), "count": n}
            if wrap:
                out.update({k: g.slim(v, **keep) for k, v in wrap.items() if k != "Results"})
            if len(_dump(out)) <= g.MAX_CHARS or n <= 1:
                break
            n = max(n // 2, 1)
        if n < len(rows):
            out["truncated"] = True
            out["next"] = f"{len(rows) - n} more rows remain: call again with offset={skip + n}."
            return _dump(out)
        if skip == 0 and not _has_cut(out["items"]):
            return None
        return _dump(out)
    if secret:
        return None
    slimmed = g.slim(data)
    text = _dump(slimmed)
    if len(text) > g.MAX_CHARS:
        return _dump({"truncated": True, "partial": text[:g.MAX_CHARS],
                      "next": "The reply is cut and this tool cannot page it; narrow the request with the tool's filters."})
    if _has_cut(slimmed) and isinstance(slimmed, dict):
        slimmed["next"] = "Some lists were cut to 50 items; this tool cannot page them, narrow the request with the tool's filters."
        return _dump(slimmed)
    return None


apply()
