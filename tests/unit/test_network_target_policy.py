"""G-01: network scanner target policy, DNS-rebinding protection (IP pinning) and redirect handling.

Fully offline: DNS answers and socket connections are faked; no packet leaves the test process.
"""
from __future__ import annotations

import socket
from types import SimpleNamespace

import httpx
import pytest

from app.scanners.base import CollectionContext
from app.scanners.network import collector as netcol
from app.scanners.network import target_policy as tp
from app.scanners.network.collector import NetworkCollector, SocketTransport, expand_targets
from app.scanners.network.target_policy import TargetDenied, TargetPolicy
from app.schemas.enums import Provider

DEFAULT = TargetPolicy()

ALWAYS_DENIED = [
    "169.254.169.254",          # instance metadata (AWS/Azure/GCP/OCI)
    "169.254.170.2",            # ECS task metadata
    "fd00:ec2::254",            # AWS IMDS IPv6
    "100.100.100.200",          # Alibaba metadata
    "168.63.129.16",            # Azure WireServer
    "169.254.10.10",            # any link-local
    "fe80::1",                  # IPv6 link-local
    "0.0.0.0", "::",            # unspecified
    "224.0.0.1", "ff02::1",     # multicast
    "240.0.0.1", "255.255.255.255",   # reserved / broadcast
    "::ffff:169.254.169.254",   # IPv4-mapped metadata
    "2002:a9fe:a9fe::1",        # 6to4 wrapping 169.254.169.254
    "64:ff9b::a9fe:a9fe",       # NAT64 form of metadata (reserved)
]


@pytest.mark.parametrize("ip", ALWAYS_DENIED)
def test_always_denied_addresses_even_when_everything_is_allowed(ip):
    permissive = TargetPolicy(allow_loopback=True, allow_private=True)
    assert permissive.denial_reason(ip), ip


@pytest.mark.parametrize("ip", ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"])
def test_loopback_denied_by_default_and_allowed_only_by_opt_in(ip):
    assert DEFAULT.denial_reason(ip) == "loopback address"
    assert TargetPolicy(allow_loopback=True).is_allowed(ip)


@pytest.mark.parametrize("ip", ["10.20.0.10", "172.16.5.4", "192.168.1.1", "fd12:3456::1", "100.64.1.1"])
def test_private_ranges_allowed_by_default_and_deniable(ip):
    assert DEFAULT.is_allowed(ip)                       # existing behaviour: internal estates are scannable
    assert TargetPolicy(allow_private=False).denial_reason(ip)


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "2606:4700::1111"])
def test_public_addresses_allowed(ip):
    assert DEFAULT.is_allowed(ip)
    assert TargetPolicy(allow_private=False).is_allowed(ip)


def test_configured_denied_targets_still_apply():
    p = TargetPolicy.from_settings(SimpleNamespace(network_denied_targets=["10.99.0.0/16"]))
    assert p.denial_reason("10.99.1.2") == "address in NETWORK_DENIED_TARGETS"
    assert p.is_allowed("10.98.1.2")


def test_policy_from_real_settings_defaults():
    from app.core.config import Settings
    p = TargetPolicy.from_settings(Settings())
    assert p.allow_loopback is False and p.allow_private is True
    assert not p.is_allowed("169.254.169.254") and not p.is_allowed("127.0.0.1") and p.is_allowed("10.0.0.1")


# ------------------------------------------------------------------- resolution --
def _fake_dns(monkeypatch, answers: dict[str, list[str]] | callable):
    calls: list[str] = []

    def fake(host, port, *a, **kw):
        calls.append(host)
        ips = answers(host, len(calls)) if callable(answers) else answers[host]
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))
                for ip in ips]
    monkeypatch.setattr(tp.socket, "getaddrinfo", fake)
    return calls


def test_hostname_resolving_to_metadata_is_denied(monkeypatch):
    _fake_dns(monkeypatch, {"evil.example": ["169.254.169.254"]})
    with pytest.raises(TargetDenied, match="link-local|metadata"):
        DEFAULT.resolve("evil.example")


def test_hostname_with_any_denied_address_is_denied_as_a_whole(monkeypatch):
    _fake_dns(monkeypatch, {"mixed.example": ["8.8.8.8", "127.0.0.1"]})
    with pytest.raises(TargetDenied):
        DEFAULT.resolve("mixed.example")


@pytest.mark.parametrize("name", ["localhost", "2130706433", "0x7f.1", "127.1"])
def test_names_and_numeric_forms_resolving_to_loopback_are_denied(monkeypatch, name):
    _fake_dns(monkeypatch, lambda host, n: ["127.0.0.1"])
    with pytest.raises(TargetDenied):
        DEFAULT.resolve(name)


def test_allowed_hostname_returns_first_validated_address(monkeypatch):
    _fake_dns(monkeypatch, {"ok.example": ["8.8.8.8", "8.8.4.4"]})
    assert DEFAULT.resolve("ok.example") == "8.8.8.8"


def test_ip_literals_are_checked_without_dns(monkeypatch):
    calls = _fake_dns(monkeypatch, {})
    assert DEFAULT.resolve("10.0.0.1") == "10.0.0.1"
    assert DEFAULT.resolve("[2606:4700::1111]") == "2606:4700::1111"
    with pytest.raises(TargetDenied):
        DEFAULT.resolve("169.254.169.254")
    assert calls == []


# ---------------------------------------------------------------- DNS rebinding --
def test_transport_pins_the_validated_address_dns_rebinding(monkeypatch):
    """First answer is public, every later answer points at loopback/metadata. All connections must go to the
    first (validated) address and DNS must be consulted only once."""
    dns_calls = _fake_dns(monkeypatch, lambda host, n: ["8.8.8.8"] if n == 1 else ["169.254.169.254"])
    connects: list[tuple] = []

    class FakeSock:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_connect(addr, timeout=None):
        connects.append(addr)
        return FakeSock()
    monkeypatch.setattr(netcol.socket, "create_connection", fake_connect)
    t = SocketTransport(timeout=1, policy=TargetPolicy())
    for _ in range(5):
        assert t.port_open("rebind.example", 443)
    assert dns_calls == ["rebind.example"]
    assert connects == [("8.8.8.8", 443)] * 5


def test_transport_never_connects_to_denied_hostname(monkeypatch):
    _fake_dns(monkeypatch, {"internal-meta.example": ["169.254.169.254"]})
    monkeypatch.setattr(netcol.socket, "create_connection",
                        lambda *a, **k: pytest.fail("connection attempted to a denied address"))
    t = SocketTransport(timeout=1)
    with pytest.raises(TargetDenied):
        t.resolve_target("internal-meta.example")
    with pytest.raises(TargetDenied):          # denial is explicit, never reported as "port closed"
        t.port_open("internal-meta.example", 443)


def test_tls_handshake_connects_to_pinned_ip_but_keeps_sni(monkeypatch):
    _fake_dns(monkeypatch, {"svc.example": ["8.8.8.8"]})
    seen = {}

    class Raw:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_connect(addr, timeout=None):
        seen["addr"] = addr
        return Raw()

    class Wrapped:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)

        def getpeercert(self, binary_form=False):
            return b""

    def fake_wrap(self, sock, server_hostname=None, **kw):
        seen["sni"] = server_hostname
        return Wrapped()
    monkeypatch.setattr(netcol.socket, "create_connection", fake_connect)
    monkeypatch.setattr(netcol.ssl.SSLContext, "wrap_socket", fake_wrap)
    SocketTransport(timeout=1).tls_handshake("svc.example", 443, None, None, "svc.example")
    assert seen == {"addr": ("8.8.8.8", 443), "sni": "svc.example"}


# ------------------------------------------------------------ target expansion --
def test_expand_targets_excludes_denied_literals_and_reports_them():
    excluded: dict[str, str] = {}
    out = expand_targets(["10.0.0.1", "169.254.169.254", "127.0.0.1:8443", "app.example:443", "10.0.0.0/30"],
                         1024, [], TargetPolicy(), excluded)
    assert out == [("10.0.0.1", None), ("app.example", 443), ("10.0.0.1", None), ("10.0.0.2", None)]
    assert set(excluded) == {"169.254.169.254", "127.0.0.1:8443"}


def test_expand_targets_still_enforces_max_hosts():
    with pytest.raises(netcol.TargetError):
        expand_targets(["10.0.0.0/16"], 100, [], TargetPolicy())


def test_expand_targets_range_over_link_local_yields_nothing():
    excluded: dict[str, str] = {}
    assert expand_targets(["169.254.169.0/24"], 1024, [], TargetPolicy(), excluded) == []
    assert excluded == {"169.254.169.0/24": "link-local address"}


# --------------------------------------------------------------- collector level --
def _run(settings: dict, app_settings=None, factory=None):
    col = NetworkCollector(settings=settings, credentials=None, auth_method="none", app_settings=app_settings,
                           client_factory=factory)
    return col.run(CollectionContext(provider=Provider.NETWORK, collector_name="network"))


def test_collector_records_denied_literal_target_and_does_not_connect(monkeypatch):
    monkeypatch.setattr(netcol.socket, "create_connection",
                        lambda *a, **k: pytest.fail("connection attempted to a denied address"))
    res = _run({"targets": ["169.254.169.254", "127.0.0.1"], "tls_ports": [443]})
    assert res.assets == []
    skipped = {r.resource_id: r for r in res.resources}
    assert set(skipped) == {"169.254.169.254", "127.0.0.1"}
    assert all(r.status.value == "skipped" and "network target policy" in r.detail for r in skipped.values())


def test_collector_denies_hostname_resolving_to_loopback(monkeypatch):
    _fake_dns(monkeypatch, {"sneaky.example": ["127.0.0.1"]})
    monkeypatch.setattr(netcol.socket, "create_connection",
                        lambda *a, **k: pytest.fail("connection attempted to a denied address"))
    res = _run({"targets": ["sneaky.example"], "tls_ports": [443]})
    assert res.assets == []
    [r] = res.resources
    assert r.resource_id == "tls://sneaky.example:443" and r.status.value == "skipped"
    assert r.detail == "denied by network target policy"
    assert [e.error_type for e in res.errors] == ["invalid_configuration"]


def test_validation_counts_only_allowed_targets():
    col = NetworkCollector(settings={"targets": ["10.0.0.1", "169.254.169.254"]}, credentials=None,
                           auth_method="none")
    v = col.validate_credentials()
    assert v.valid and v.checks[0].detail == "1 target(s)"


# --------------------------------------------------------------------- redirects --
def test_network_scanner_issues_no_http_requests():
    """The scanner speaks raw TLS/SSH only, so there is no redirect to follow."""
    src = (netcol.__file__)
    text = open(src, encoding="utf-8").read()
    for marker in ("httpx", "requests", "urllib", "http.client"):
        assert f"import {marker}" not in text and f"from {marker}" not in text


def test_groq_client_never_follows_redirects():
    from pydantic import SecretStr

    from app.ai.groq_client import GroqClient
    from app.core.config import Settings
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(str(req.url))
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})
    c = GroqClient(Settings(groq_api_key=SecretStr("gsk_test_not_real"), groq_max_retries=1),
                   transport=httpx.MockTransport(handler), sleep=lambda s: None)
    assert c._client.follow_redirects is False
    with pytest.raises(Exception):
        c.chat_json("s", "u")
    assert seen and all("169.254.169.254" not in u for u in seen)
