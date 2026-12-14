"""M0 API contract baseline harness (test-only; no application code is changed).

Records the observable behaviour of every existing HTTP operation so later modules can prove backward
compatibility:

* ``normalize``      - replaces volatile values (UUIDs, run timestamps, tokens, hashes, durations) with stable
                       placeholders. Data timestamps far from "now" (certificate validity etc.) are kept.
* ``record``         - captures status, selected headers and the normalised body of a response.
* ``compare``        - backward-compatibility comparison: everything recorded must still be present and equal;
                       *additional* dict keys in the new response are allowed (additive, compatible change) and
                       are reported separately. Lists must keep their length and order.

Snapshots are (re)written with ``QSAFE_UPDATE_CONTRACT_SNAPSHOTS=1``.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

# Fixed engine clock for contract runs: fixture certificates carry absolute dates, so findings such as
# "Certificate Expiring Soon" depend on the scan time. Pinning it keeps the baseline valid on any day.
PINNED_NOW = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)

_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_JWT = re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]+\b")
_SHA256 = re.compile(r"\b[0-9a-f]{64}\b")
_TS = re.compile(r"\b(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?\b")
_VOLATILE_KEYS = {"duration_seconds", "request_id", "access_token", "latency_ms", "task_id", "license_id"}
# Lists whose order is produced by parallel collector completion (not a contract): sorted when recorded.
_CONCURRENT_LISTS = {"history": ("status", "phase", "message"),
                     "provider_runs": ("provider", "label", "status")}
# Lists of identified objects whose order is not guaranteed by the API (ties in the sort key, or concurrency):
# compared by identity instead of position. Findings are *not* listed: their order is deterministic.
# "algorithm": PQ-readiness top-N lists use Counter.most_common(), whose tie order follows thread timing (G-10).
_IDENTITY_KEYS = ("bom-ref", "asset_id", "algorithm")
_RECORDED_HEADERS = ("content-type", "content-disposition", "x-cbom-validation", "www-authenticate",
                     "content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy",
                     "cache-control")
_HEADER_PRESENCE = ("x-content-sha256", "x-request-id")


def _ts_repl(m: re.Match) -> str:
    try:
        dt = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}" + (m.group(4) or "").replace("Z", "+00:00"))
    except ValueError:
        return m.group(0)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    near_real_now = abs(dt - now) < timedelta(days=2)
    near_pinned = abs(dt - PINNED_NOW) < timedelta(seconds=5)
    return "<timestamp>" if (near_real_now or near_pinned) else m.group(0)


def normalize_text(s: str) -> str:
    s = _JWT.sub("<jwt>", s)
    s = _UUID.sub("<uuid>", s)
    s = _SHA256.sub("<sha256>", s)
    return _TS.sub(_ts_repl, s)


def normalize(value: Any, key: str | None = None) -> Any:
    if key in _VOLATILE_KEYS and value is not None:
        return f"<{key}>"
    if isinstance(value, dict):
        return {k: normalize(v, k) for k, v in value.items()}
    if isinstance(value, list):
        items = [normalize(v) for v in value]
        if key in _CONCURRENT_LISTS and all(isinstance(i, dict) for i in items):
            fields = _CONCURRENT_LISTS[key]
            items.sort(key=lambda i: tuple(str(i.get(f)) for f in fields))
        return items
    if isinstance(value, str):
        return normalize_text(value)
    return value


def _body(resp) -> dict[str, Any]:
    ctype = resp.headers.get("content-type", "")
    raw = resp.content
    if not raw:
        return {"kind": "empty"}
    if "json" in ctype:
        return {"kind": "json", "json": normalize(resp.json())}
    if ctype.startswith("text/csv"):
        rows = list(csv.reader(io.StringIO(raw.decode("utf-8-sig"))))
        return {"kind": "csv", "rows": normalize(rows)}
    text = raw.decode("utf-8", errors="replace")
    # Embedded JSON data block (HTML report): compared as canonical JSON, independent of row order.
    embedded = None
    m = re.search(r'<script id="data" type="application/json">(.*?)</script>', text, flags=re.S)
    if m:
        embedded = _canonical(normalize(json.loads(m.group(1))))
        text = text[:m.start()] + text[m.end():]
    norm = _GENERATED.sub("Generated <timestamp>", normalize_text(text))
    # The "Scan duration" tile renders real wall-clock time ("0s" normally, "1s" on a loaded machine), just like the
    # volatile ``duration_seconds`` JSON field, so it is normalised the same way.
    norm = _DURATION_TILE.sub(r"\1<duration>\2", norm)
    # Table rows follow collector completion order, so markup is compared as a sorted multiset of tag-delimited
    # fragments: any added, removed or changed cell still changes the hash.
    fragments = sorted(f.strip() for f in re.split(r"(?=<)", norm) if f.strip())
    headings = re.findall(r"<h[1-3][^>]*>(.*?)</h[1-3]>", text, flags=re.S | re.I)
    out = {"kind": "text", "fragment_count": len(fragments),
           "sha256_sorted_fragments": hashlib.sha256("\n".join(fragments).encode()).hexdigest(),
           "headings": [re.sub(r"<[^>]+>|\s+", " ", h).strip() for h in headings]}
    if embedded is not None:
        out["embedded_data_sha256"] = hashlib.sha256(json.dumps(embedded, sort_keys=True).encode()).hexdigest()
    return out


_GENERATED = re.compile(r"Generated \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC")
_DURATION_TILE = re.compile(r'(<div class="v">)[^<]*(</div><div class="l">Scan duration</div>)')


def _canonical(v: Any) -> Any:
    if isinstance(v, dict):
        return {k: _canonical(x) for k, x in v.items()}
    if isinstance(v, list):
        return sorted((_canonical(x) for x in v), key=lambda x: json.dumps(x, sort_keys=True))
    return v


def record(resp) -> dict[str, Any]:
    h = {k: normalize_text(resp.headers[k]) for k in _RECORDED_HEADERS if k in resp.headers}
    h.update({k: "<present>" for k in _HEADER_PRESENCE if k in resp.headers})
    return {"status": resp.status_code, "headers": h, "body": _body(resp)}


def _identity_key(items: list) -> str | None:
    if not items or not all(isinstance(i, dict) for i in items):
        return None
    for k in _IDENTITY_KEYS:
        if all(k in i for i in items) and len({json.dumps(i[k]) for i in items}) == len(items):
            return k
    return None


def compare(expected: Any, actual: Any, path: str = "$") -> tuple[list[str], list[str]]:
    """Return (breaking_differences, additive_extras)."""
    breaking: list[str] = []
    extras: list[str] = []
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return [f"{path}: type changed dict -> {type(actual).__name__}"], []
        for k, v in expected.items():
            if k not in actual:
                breaking.append(f"{path}.{k}: removed")
                continue
            b, e = compare(v, actual[k], f"{path}.{k}")
            breaking += b
            extras += e
        extras += [f"{path}.{k}: added" for k in actual if k not in expected]
    elif isinstance(expected, list):
        if not isinstance(actual, list):
            return [f"{path}: type changed list -> {type(actual).__name__}"], []
        ident = _identity_key(expected)
        if ident and _identity_key(actual) == ident:
            exp_map = {e[ident]: e for e in expected}
            act_map = {a[ident]: a for a in actual}
            breaking += [f"{path}[{ident}={k}]: removed" for k in exp_map if k not in act_map]
            breaking += [f"{path}[{ident}={k}]: unexpected new item" for k in act_map if k not in exp_map]
            for k in exp_map.keys() & act_map.keys():
                br, ex = compare(exp_map[k], act_map[k], f"{path}[{ident}={k}]")
                breaking += br
                extras += ex
            return breaking, extras
        if len(expected) != len(actual):
            breaking.append(f"{path}: length {len(expected)} -> {len(actual)}")
        for i, (a, b) in enumerate(zip(expected, actual)):
            br, ex = compare(a, b, f"{path}[{i}]")
            breaking += br
            extras += ex
    elif expected != actual:
        breaking.append(f"{path}: {json.dumps(expected)[:120]} -> {json.dumps(actual)[:120]}")
    return breaking, extras
