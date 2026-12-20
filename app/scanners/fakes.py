"""Recording fake SDK clients for offline fixtures and tests.

``FakeClient({"vaults.list_by_subscription": [...], "get_key": fn})`` behaves like an SDK client:
attribute chains resolve to nested fakes; calls are recorded in ``calls`` (shared log) so tests can
assert that only read-only verbs were used. Dict responses are converted to attribute objects.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

READ_VERB_PREFIXES = ("list", "get", "describe", "show", "select", "read", "fetch", "head", "iter", "search",
                      "lookup", "version", "exec_read", "stat", "listdir", "open_read", "connect", "close",
                      "cursor", "execute", "credential", "client", "paginate", "get_paginator", "begin_list",
                      "query")


class AttrDict(dict):
    """dict that also supports attribute access (mimics both boto3 dicts and Azure/GCP model objects)."""

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError:
            if name == "_raw":
                return self
            if name.startswith("_"):
                # dunder / private probes (pickle, pydantic, copy) must behave like a normal object
                raise AttributeError(name) from None
            return None

    def __setattr__(self, name: str, value: Any) -> None:
        self[name] = value


def ns(value: Any) -> Any:
    """Recursively convert dicts into AttrDicts (keeps lists)."""
    if isinstance(value, dict):
        return AttrDict({k: ns(v) for k, v in value.items()})
    if isinstance(value, list):
        return [ns(v) for v in value]
    return value


class FakeError(Exception):
    def __init__(self, message: str, status_code: int | None = None, code: str | None = None):
        super().__init__(message)
        self.status_code = status_code
        if code:
            self.response = {"Error": {"Code": code, "Message": message},
                             "ResponseMetadata": {"HTTPStatusCode": status_code or 400}}


def _raise_spec(spec: dict) -> None:
    raise FakeError(spec.get("message", "fake error"), spec.get("status_code"), spec.get("code"))


class FakeClient:
    def __init__(self, responses: dict[str, Any], calls: list[str] | None = None, prefix: str = ""):
        object.__setattr__(self, "_responses", responses)
        object.__setattr__(self, "_calls", calls if calls is not None else [])
        object.__setattr__(self, "_prefix", prefix)

    @property
    def calls(self) -> list[str]:
        return self._calls

    def __getattr__(self, name: str):
        path = f"{self._prefix}{name}"
        if name == "get_paginator" and path not in self._responses:
            # boto3-style paginator: responses["paginate.<operation>"] = [page, page, ...]
            def get_paginator(op: str):
                calls = self._calls
                pages = self._responses.get(f"{self._prefix}paginate.{op}")

                class _Paginator:
                    def paginate(self, **_kw):
                        calls.append(op)
                        if pages is None:
                            raise FakeError(f"no pages for {op}", 404)
                        if isinstance(pages, dict) and "__raise__" in pages:
                            _raise_spec(pages["__raise__"])
                        if isinstance(pages, dict) and "__by_arg__" in pages:
                            key = str(next(iter(_kw.values()), "*"))
                            return list(pages["__by_arg__"].get(key, pages["__by_arg__"].get("*", [])))
                        return list(pages)
                return _Paginator()
            return get_paginator
        if any(k.startswith(path + ".") for k in self._responses):
            return FakeClient(self._responses, self._calls, path + ".")
        if path not in self._responses:
            raise AttributeError(f"fake has no response for {path}")

        def method(*args, **kwargs):
            self._calls.append(path)
            resp = self._responses[path]
            if callable(resp):
                return resp(*args, **kwargs)
            if isinstance(resp, dict) and "__raise__" in resp:
                _raise_spec(resp["__raise__"])
            if isinstance(resp, dict) and "__by_arg__" in resp:
                key = str(args[0]) if args else str(next(iter(kwargs.values()), ""))
                val = resp["__by_arg__"].get(key, resp["__by_arg__"].get("*"))
                if isinstance(val, dict) and "__raise__" in val:
                    _raise_spec(val["__raise__"])
                return ns(val)
            return ns(resp)
        return method


class FixtureFactory:
    """Client factory backed by fixture data: ``{"method_name": {"arg-key"|"*": {responses}}}``."""

    def __init__(self, data: dict[str, Any], calls: list[str] | None = None):
        self.data = data
        self.calls: list[str] = calls if calls is not None else []

    def __getattr__(self, name: str):
        if name not in self.data:
            raise AttributeError(name)

        def make(*args, **_kwargs):
            spec = self.data[name]
            key = "|".join(str(a) for a in args) if args else "*"
            responses = spec.get(key, spec.get("*"))
            if responses is None:
                raise FakeError(f"no fixture for {name}({key})", 404)
            if isinstance(responses, dict) and "__raise__" in responses:
                _raise_spec(responses["__raise__"])
            if isinstance(responses, dict) and "__value__" in responses:
                return ns(responses["__value__"])
            return FakeClient(responses, self.calls)
        return make


FIXTURE_DIR = Path(__file__).resolve().parents[2] / "samples" / "fixtures"


def load_fixture(provider: str, name: str | None) -> dict[str, Any]:
    fname = (name or "default").replace("/", "").replace("\\", "").replace("..", "")
    path = FIXTURE_DIR / provider / f"{fname}.json"
    if not path.is_file():
        raise FileNotFoundError(f"fixture not found: {provider}/{fname}")
    return json.loads(path.read_text(encoding="utf-8"))


class FakeCursor:
    def __init__(self, conn: "FakeDbConnection"):
        self.conn = conn
        self.description = None
        self._rows: list[tuple] = []

    def execute(self, sql: str, params: Any = None):
        self.conn.statements.append(sql.strip())
        for pattern, spec in self.conn.queries.items():
            if pattern.upper() in sql.upper():
                if isinstance(spec, dict) and "__raise__" in spec:
                    _raise_spec(spec["__raise__"])
                cols = spec.get("columns", [])
                self.description = [(c, None, None, None, None, None, None) for c in cols]
                self._rows = [tuple(r) for r in spec.get("rows", [])]
                return self
        raise FakeError(f"no fixture for query: {sql[:60]}", 400)

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)

    def close(self):
        pass


class FakeDbConnection:
    """DB-API 2.0 style fake. ``queries`` maps a SQL substring to {"columns": [...], "rows": [[...]]}."""

    def __init__(self, queries: dict[str, Any]):
        self.queries = queries
        self.statements: list[str] = []
        self.closed = False

    def cursor(self):
        return FakeCursor(self)

    def close(self):
        self.closed = True
