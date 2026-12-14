"""Network target policy for the read-only network scanner (G-01: SSRF / DNS-rebinding protection).

Every address the scanner connects to is checked here, and the check is made on the *resolved* address,
not on the string the user typed:

* IP literals and CIDR ranges are checked when targets are expanded.
* Hostnames are resolved once per collection run; **every** returned address must pass the policy (a mixed
  answer such as ``[203.0.113.5, 169.254.169.254]`` is rejected as a whole) and the first address is then
  *pinned*: all later connections for that hostname go to the pinned IP, so a second DNS answer (DNS
  rebinding) can never redirect a probe. SNI and certificate hostname checks still use the hostname.
* Address forms that hide another address (IPv4-mapped IPv6, 6to4, Teredo) are unwrapped and checked too,
  and numeric forms such as ``2130706433`` or ``0x7f.1`` are caught because the resolver output is checked.

The scanner speaks raw TLS/SSH only; it never issues HTTP requests, so there are no HTTP redirects to follow.

Always denied (not configurable): unspecified, multicast, link-local (includes 169.254.169.254), reserved and
broadcast addresses, and known cloud metadata / platform endpoints.
Denied by default: loopback (``NETWORK_ALLOW_LOOPBACK_TARGETS=true`` to allow, e.g. for local testing).
Allowed by default: private ranges (RFC 1918, ULA, CGNAT) because scanning internal estates is the purpose of
this collector; set ``NETWORK_ALLOW_PRIVATE_TARGETS=false`` on shared/SaaS deployments.
Additional denials: ``NETWORK_DENIED_TARGETS`` (CIDR list, unchanged behaviour).
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Any, Union

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

# Cloud metadata / platform service addresses that are never legitimate scan targets.
METADATA_ADDRESSES = frozenset(ipaddress.ip_address(a) for a in (
    "169.254.169.254",   # AWS / Azure / GCP / OCI / OpenStack instance metadata
    "169.254.170.2",     # AWS ECS task metadata
    "fd00:ec2::254",     # AWS IMDS over IPv6
    "100.100.100.200",   # Alibaba Cloud metadata
    "168.63.129.16",     # Azure WireServer / platform DNS
))


class TargetDenied(ValueError):
    """The target (or one of the addresses it resolves to) is not permitted by the network target policy."""


def _embedded(ip: IPAddress) -> list[IPAddress]:
    """The address itself plus any IPv4 address hidden inside an IPv6 form."""
    out: list[IPAddress] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        for inner in (ip.ipv4_mapped, ip.sixtofour, ip.teredo[1] if ip.teredo else None):
            if inner is not None:
                out.append(inner)
    return out


@dataclass(frozen=True)
class TargetPolicy:
    denied: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = field(default_factory=tuple)
    allow_loopback: bool = False
    allow_private: bool = True

    @classmethod
    def from_settings(cls, app_settings: Any) -> "TargetPolicy":
        denied = list(getattr(app_settings, "network_denied_targets", None) or [])
        return cls(denied=tuple(ipaddress.ip_network(d, strict=False) for d in denied),
                   allow_loopback=bool(getattr(app_settings, "network_allow_loopback_targets", False)),
                   allow_private=bool(getattr(app_settings, "network_allow_private_targets", True)))

    # ------------------------------------------------------------------ checks --
    def denial_reason(self, ip: IPAddress | str) -> str | None:
        """None when the address may be scanned, otherwise a short, non-sensitive reason."""
        addr = ipaddress.ip_address(ip) if isinstance(ip, str) else ip
        for a in _embedded(addr):
            if a in METADATA_ADDRESSES:
                return "cloud metadata endpoint"
            if a.is_unspecified:
                return "unspecified address"
            if a.is_multicast:
                return "multicast address"
            if a.is_link_local:
                return "link-local address"
            if a.is_loopback:
                if not self.allow_loopback:
                    return "loopback address"
                continue
            if a.is_reserved or (isinstance(a, ipaddress.IPv4Address) and a == ipaddress.IPv4Address(
                    "255.255.255.255")):
                return "reserved address"
            if any(a.version == n.version and a in n for n in self.denied):
                return "address in NETWORK_DENIED_TARGETS"
            if not self.allow_private and (a.is_private or a in ipaddress.ip_network("100.64.0.0/10")) \
                    and not a.is_global:
                return "private address (NETWORK_ALLOW_PRIVATE_TARGETS=false)"
        return None

    def is_allowed(self, ip: IPAddress | str) -> bool:
        return self.denial_reason(ip) is None

    def check(self, ip: IPAddress | str) -> None:
        reason = self.denial_reason(ip)
        if reason:
            raise TargetDenied(reason)

    # --------------------------------------------------------------- resolving --
    def resolve(self, host: str) -> str:
        """Resolve ``host`` and validate every returned address; return the address to pin.

        Raises ``TargetDenied`` if any address is denied, ``OSError`` if the name does not resolve.
        """
        try:
            literal = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            literal = None
        if literal is not None:
            self.check(literal)
            return str(literal)
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
        addrs: list[str] = []
        for info in infos:
            a = info[4][0].split("%", 1)[0]        # drop IPv6 zone id
            if a not in addrs:
                addrs.append(a)
        if not addrs:
            raise OSError(f"no addresses for {host}")
        for a in addrs:
            reason = self.denial_reason(a)
            if reason:
                raise TargetDenied(f"{host} resolves to a denied address ({reason})")
        return addrs[0]
