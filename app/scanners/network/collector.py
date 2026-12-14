"""Network collector: TLS endpoint fingerprinting and SSH algorithm negotiation (no login).

For each reachable TLS port: protocol versions (accepted / rejected / not testable by the local TLS
library), accepted TLS<=1.2 cipher suites (one-suite-per-handshake enumeration), the negotiated TLS 1.3
suite, the presented leaf certificate and whether it validates against the system trust store.
For SSH: server banner and KEXINIT algorithm lists.

Limitations are explicit: Python's ssl module cannot report the negotiated TLS 1.3 key-exchange group,
cannot restrict TLS 1.3 suites, and (before 3.13) only exposes the leaf certificate.
"""
from __future__ import annotations

import dataclasses
import ipaddress
import socket
import ssl
import struct
import threading
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from cryptography import x509

from app.engine.algorithms import parse_cipher_suite
from app.scanners.base import (BaseCollector, CollectionContext, CredentialValidationResult, ScanCancelled,
                               ValidationCheck, utcnow)
from app.scanners.common import certificate_asset, certificate_metadata
from app.schemas.asset import AssetLocation, NormalizedAsset, ProtocolDetails
from app.scanners.network.target_policy import TargetDenied, TargetPolicy
from app.schemas.enums import AssetType, CryptoPurpose, EvidenceStatus, Exposure, Layer, Provider, ResourceStatus

TLS_VERSIONS = [("TLS1.3", "TLSv1_3"), ("TLS1.2", "TLSv1_2"), ("TLS1.1", "TLSv1_1"), ("TLS1.0", "TLSv1")]


class TargetError(ValueError):
    pass


def expand_targets(targets: list[str], max_hosts: int, denied: list[str], policy: TargetPolicy | None = None,
                   excluded: dict[str, str] | None = None) -> list[tuple[str, int | None]]:
    """Expand literal IPs / CIDR ranges and drop addresses the target policy denies.

    ``excluded`` (optional) receives ``{original target: reason}`` for targets with denied addresses.
    Hostnames are returned unchanged; they are resolved and checked at connection time (see target_policy).
    """
    if policy is None:
        policy = TargetPolicy(denied=tuple(ipaddress.ip_network(d, strict=False) for d in denied))
    out: list[tuple[str, int | None]] = []
    for t in targets:
        host, port = t, None
        if t.count(":") == 1:
            host, p = t.rsplit(":", 1)
            port = int(p)
        try:
            net = ipaddress.ip_network(host, strict=False)
        except ValueError:
            out.append((host, port))
        else:
            hosts = net.hosts() if net.num_addresses > 2 else net
            for h in hosts:
                reason = policy.denial_reason(h)
                if reason:
                    if excluded is not None:
                        excluded.setdefault(t, reason)
                    continue
                out.append((str(h), port))
                if len(out) > max_hosts:
                    break
        if len(out) > max_hosts:
            raise TargetError(f"target expansion exceeds the configured maximum of {max_hosts} hosts")
    return out


def _resolve(host: str) -> str | None:
    try:
        return socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)[0][4][0]
    except OSError:
        return None


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


class SocketTransport:
    """Real network I/O. Tests may substitute another transport.

    Every connection goes to an address that was resolved and validated by the target policy; the first
    validated address for a hostname is pinned for the lifetime of the transport (one collection run), so
    the probes for one endpoint can never be redirected by a later DNS answer.
    """

    def __init__(self, timeout: float, policy: TargetPolicy | None = None):
        self.timeout = timeout
        self.policy = policy or TargetPolicy()
        self._pins: dict[str, str] = {}
        self._pin_lock = threading.Lock()

    def resolve_target(self, host: str) -> str:
        """Validated, pinned IP for ``host``. Raises TargetDenied or OSError."""
        with self._pin_lock:
            ip = self._pins.get(host)
        if ip is None:
            ip = self.policy.resolve(host)
            with self._pin_lock:
                ip = self._pins.setdefault(host, ip)
        return ip

    def _connect(self, host: str, port: int) -> socket.socket:
        return socket.create_connection((self.resolve_target(host), port), timeout=self.timeout)

    def port_open(self, host: str, port: int) -> bool:
        try:
            with self._connect(host, port):
                return True
        except OSError:
            return False

    def tls_handshake(self, host: str, port: int, version: str | None, cipher: str | None, sni: str | None,
                      verify: bool = False) -> dict[str, Any]:
        if verify:
            ctx = ssl.create_default_context()
            ctx.check_hostname = bool(sni)
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # inventory, not trust: weak endpoints must still be observable
            ctx.set_ciphers((cipher or "ALL:COMPLEMENTOFALL") + ":@SECLEVEL=0")
        if version:
            v = getattr(ssl.TLSVersion, version)
            with warnings.catch_warnings():   # probing legacy TLS 1.0/1.1 is the point of the check
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = v
                ctx.maximum_version = v
        with self._connect(host, port) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as s:
                chain: list[bytes] = []
                if hasattr(s, "get_unverified_chain"):
                    try:
                        chain = [c.public_bytes(ssl.Encoding.DER) if hasattr(c, "public_bytes") else c
                                 for c in (s.get_unverified_chain() or [])]
                    except Exception:  # noqa: BLE001
                        chain = []
                if not chain:
                    leaf = s.getpeercert(binary_form=True)
                    chain = [leaf] if leaf else []
                return {"version": s.version(), "cipher": s.cipher()[0] if s.cipher() else None, "chain": chain}

    def local_ciphers(self, version: str) -> list[str]:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        try:
            ctx.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        return [c["name"] for c in ctx.get_ciphers() if c.get("protocol") != "TLSv1.3"]

    def ssh_kexinit(self, host: str, port: int) -> dict[str, Any] | None:
        with self._connect(host, port) as s:
            s.settimeout(self.timeout)
            banner = b""
            while not banner.endswith(b"\n") and len(banner) < 512:
                ch = s.recv(1)
                if not ch:
                    return None
                banner += ch
            s.sendall(b"SSH-2.0-QSafeCBOM_1.0\r\n")
            hdr = _recvn(s, 5)
            plen, padlen = struct.unpack(">IB", hdr)
            if plen > 35000:
                return None
            payload = _recvn(s, plen - 1)[: plen - 1 - padlen]
        return parse_kexinit(banner.decode(errors="replace").strip(), payload)


def _recvn(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("connection closed")
        buf += chunk
    return buf


def parse_kexinit(banner: str, payload: bytes) -> dict[str, Any] | None:
    if not payload or payload[0] != 20:  # SSH_MSG_KEXINIT
        return None
    off, lists = 17, []
    for _ in range(10):
        ln = struct.unpack(">I", payload[off:off + 4])[0]
        lists.append(payload[off + 4: off + 4 + ln].decode(errors="replace").split(",") if ln else [])
        off += 4 + ln
    keys = ["kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c"]
    return {"banner": banner, **dict(zip(keys, lists[:6]))}


class NetworkCollector(BaseCollector):
    provider = Provider.NETWORK
    collector_name = "network-collector"
    supported_auth_methods = ("none", "fixture")

    def default_client_factory(self):
        if self.auth_method == "fixture":
            from app.scanners.fakes import load_fixture
            return FixtureTransport(load_fixture("network", self.settings.get("fixture_name")))
        return SocketTransport(float(self.settings.get("timeout_seconds", 4)), policy=self._policy())

    def _limits(self) -> tuple[int, list[str]]:
        s = self.app_settings
        return (getattr(s, "network_max_hosts", 1024), list(getattr(s, "network_denied_targets", [])))

    def _policy(self) -> TargetPolicy:
        policy = TargetPolicy.from_settings(self.app_settings)
        if self.settings.get("deny_private_targets"):          # per-provider tightening only, never loosening
            policy = dataclasses.replace(policy, allow_private=False)
        return policy

    def validate_credentials(self) -> CredentialValidationResult:
        max_hosts, denied = self._limits()
        try:
            targets = expand_targets(self.settings.get("targets") or [], max_hosts, denied, self._policy())
        except (TargetError, ValueError) as exc:
            return self._invalid("invalid_configuration", str(exc))
        return CredentialValidationResult("network", "not_required",
                                          [ValidationCheck("targets_valid", True, f"{len(targets)} target(s)")])

    def collect(self, ctx: CollectionContext) -> None:
        max_hosts, denied = self._limits()
        excluded: dict[str, str] = {}
        targets = expand_targets(self.settings.get("targets") or [], max_hosts, denied, self._policy(), excluded)
        for target, reason in excluded.items():
            ctx.resource("network_target", target, status=ResourceStatus.SKIPPED,
                         detail=f"address(es) excluded by network target policy: {reason}")
        tls_ports = list(self.settings.get("tls_ports") or [443])
        ssh_ports = list(self.settings.get("ssh_ports") or [])
        workers = int(self.settings.get("max_workers", 16))
        exposure = {"internet": Exposure.INTERNET, "internal": Exposure.INTERNAL}.get(
            self.settings.get("exposure"), Exposure.NETWORK_REACHABLE)
        t = self.client_factory
        probes: list[tuple[str, int, str]] = []
        for host, port in targets:
            if port:
                probes.append((host, port, "ssh" if port in ssh_ports else "tls"))
            else:
                probes += [(host, p, "tls") for p in tls_ports] + [(host, p, "ssh") for p in ssh_ports]
        # Each probe records into its own buffer; buffers are flushed in probe (configuration) order, so the
        # recorded assets/resources/errors never depend on thread completion order (G-10).
        buffers = [_ProbeRecorder(ctx) for _ in probes]
        try:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                futs = {ex.submit(self._probe, buffers[i], t, h, p, kind, exposure): i
                        for i, (h, p, kind) in enumerate(probes)}
                for fut in as_completed(futs):
                    i = futs[fut]
                    h, p, kind = probes[i]
                    try:
                        fut.result()
                    except ScanCancelled:
                        for f in futs:
                            f.cancel()
                        raise
                    except Exception as exc:  # noqa: BLE001
                        buffers[i].error(f"{kind}_probe", exc, resource_id=f"{h}:{p}")
                        buffers[i].resource(f"{kind}_endpoint", f"{kind}://{h}:{p}",
                                            status=ResourceStatus.INACCESSIBLE, detail="probe failed",
                                            location=AssetLocation(host=h, port=p))
        finally:
            for b in buffers:
                b.flush()
        ctx.limitation("Network: the negotiated TLS 1.3 key-exchange group (e.g. X25519MLKEM768) is not "
                       "observable with the Python TLS stack; TLS 1.3 key exchange is reported as unknown.")
        ctx.limitation("Network: protocol versions the scanner's local TLS library cannot offer are reported "
                       "as 'not tested', never as rejected.")

    def _probe(self, ctx: CollectionContext, t: Any, host: str, port: int, kind: str, exposure: Exposure) -> None:
        ctx.check_cancelled()
        resolver = getattr(t, "resolve_target", None)
        if resolver is not None:
            try:
                ip = resolver(host)          # validated + pinned; every connection below uses this address
            except TargetDenied as exc:
                ctx.error("target_policy", str(exc), resource_id=f"{host}:{port}", error_type="invalid_configuration")
                ctx.resource(f"{kind}_endpoint", f"{kind}://{host}:{port}", status=ResourceStatus.SKIPPED,
                             detail="denied by network target policy",
                             location=AssetLocation(host=host, port=port, service=kind.upper(),
                                                    endpoint=f"{kind}://{host}:{port}"))
                return
            except OSError:
                ip = None                    # unresolvable: the port check below reports it as closed/filtered
        else:
            ip = host if _is_ip(host) else _resolve(host)
        loc = AssetLocation(host=host, ip_address=ip, port=port, service=kind.upper(),
                            endpoint=f"{kind}://{host}:{port}")
        if not t.port_open(host, port):
            ctx.resource(f"{kind}_endpoint", f"{kind}://{host}:{port}", status=ResourceStatus.SKIPPED,
                         detail="port closed or filtered", location=loc)
            return
        if kind == "ssh":
            self._ssh(ctx, t, host, port, loc, exposure)
        else:
            self._tls(ctx, t, host, port, loc, exposure)

    # ------------------------------------------------------------------- TLS --
    def _tls(self, ctx: CollectionContext, t: Any, host: str, port: int, loc: AssetLocation,
             exposure: Exposure) -> None:
        sni = None if _is_ip(host) else host
        accepted, rejected, not_tested = [], [], []
        suites: set[str] = set()
        chain: list[bytes] = []
        enumerate_suites = bool(self.settings.get("enumerate_cipher_suites", True))
        for label, attr in TLS_VERSIONS:
            ctx.check_cancelled()
            if not hasattr(ssl.TLSVersion, attr):
                not_tested.append(label)
                continue
            try:
                r = t.tls_handshake(host, port, attr, None, sni)
            except ssl.SSLError as exc:
                text = f"{getattr(exc, 'reason', None) or ''} {exc}".upper()
                (not_tested if "NO_PROTOCOLS_AVAILABLE" in text or "NO PROTOCOLS AVAILABLE" in text
                 else rejected).append(label)
                continue
            except (OSError, ValueError):
                rejected.append(label)
                continue
            accepted.append(label)
            if r.get("cipher"):
                suites.add(r["cipher"])
            if not chain and r.get("chain"):
                chain = r["chain"]
            if enumerate_suites and label != "TLS1.3":
                for c in t.local_ciphers(attr):
                    ctx.check_cancelled()
                    try:
                        rr = t.tls_handshake(host, port, attr, c, sni)
                        if rr.get("cipher"):
                            suites.add(rr["cipher"])
                    except (ssl.SSLError, OSError, ValueError):
                        continue
        if not accepted:
            ctx.resource("tls_endpoint", f"tls://{host}:{port}", status=ResourceStatus.PARTIAL,
                         detail="open port but no TLS handshake succeeded", location=loc)
            return
        kx = sorted({parse_cipher_suite(s).key_exchange or "unknown" for s in suites})
        ctx.add_asset(NormalizedAsset(
            asset_type=AssetType.PROTOCOL, asset_name=f"TLS endpoint {host}:{port}", identity=f"tls://{host}:{port}",
            cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY, provider=Provider.NETWORK,
            affected_layer=Layer.NETWORK, location=loc, exposure=exposure,
            protocol=ProtocolDetails(name="tls", versions_accepted=accepted, versions_rejected=rejected,
                                     versions_not_tested=not_tested, cipher_suites=sorted(suites), key_exchange=kx),
            source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
            evidence_source="TLS handshake probes (one version / one suite per handshake)", collection_time=utcnow(),
            observed_values={"versions_accepted": accepted, "versions_rejected": rejected,
                             "versions_not_tested": not_tested, "cipher_suites": sorted(suites)}))
        trusted, trust_error = None, None
        try:
            t.tls_handshake(host, port, None, None, sni, verify=True)
            trusted = True
        except ssl.SSLCertVerificationError as exc:
            trusted, trust_error = False, (exc.verify_message or "certificate verification failed")[:200]
        except Exception:  # noqa: BLE001 - trust could not be determined
            trusted = None
        for i, der in enumerate(chain):
            try:
                meta = certificate_metadata(x509.load_der_x509_certificate(der), i)
            except Exception as exc:  # noqa: BLE001
                ctx.error("parse_certificate", exc, resource_id=f"tls://{host}:{port}")
                continue
            meta.in_use = True
            ctx.add_asset(certificate_asset(
                meta, provider=Provider.NETWORK, collector=self.collector_name, location=loc,
                identity_scope=f"tls://{host}:{port}", collection_time=utcnow(),
                evidence_source="TLS handshake (certificate presented by endpoint)", exposure=exposure,
                attributes={"served_by_endpoint": True, "chain_trusted": trusted if i == 0 else None,
                            "trust_error": trust_error if i == 0 else None}))
        ctx.resource("tls_endpoint", f"tls://{host}:{port}", location=loc,
                     status=ResourceStatus.INSPECTED if not not_tested else ResourceStatus.PARTIAL,
                     detail=f"versions not testable locally: {', '.join(not_tested)}" if not_tested else None)

    # ------------------------------------------------------------------- SSH --
    def _ssh(self, ctx: CollectionContext, t: Any, host: str, port: int, loc: AssetLocation,
             exposure: Exposure) -> None:
        res = t.ssh_kexinit(host, port)
        if not res:
            ctx.resource("ssh_endpoint", f"ssh://{host}:{port}", status=ResourceStatus.PARTIAL,
                         detail="no SSH KEXINIT received", location=loc)
            return
        ciphers = sorted(set(res.get("enc_c2s", [])) | set(res.get("enc_s2c", [])))
        macs = sorted(set(res.get("mac_c2s", [])) | set(res.get("mac_s2c", [])))
        version = "2.0" if res["banner"].startswith("SSH-2.0") else res["banner"][:8]
        ctx.add_asset(NormalizedAsset(
            asset_type=AssetType.PROTOCOL, asset_name=f"SSH endpoint {host}:{port}", identity=f"ssh://{host}:{port}",
            cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY, provider=Provider.NETWORK,
            affected_layer=Layer.NETWORK, location=loc, exposure=exposure,
            protocol=ProtocolDetails(name="ssh", versions_accepted=[f"SSH{version}"],
                                     key_exchange=[k for k in res.get("kex", []) if not k.startswith(("ext-info",
                                                                                                       "kex-strict"))],
                                     host_key_algorithms=res.get("hostkey", []), cipher_suites=ciphers, macs=macs),
            source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
            evidence_source="SSH KEXINIT (unauthenticated)", collection_time=utcnow(),
            observed_values={"banner": res["banner"][:120], "kex": res.get("kex", []),
                             "hostkey": res.get("hostkey", []), "ciphers": ciphers, "macs": macs}))
        ctx.resource("ssh_endpoint", f"ssh://{host}:{port}", location=loc)


class _ProbeRecorder:
    """Buffers what one probe records and replays it into the shared context in a fixed order."""

    def __init__(self, ctx: CollectionContext):
        self._ctx = ctx
        self._ops: list[tuple[str, tuple, dict]] = []
        self._flushed = False

    def check_cancelled(self) -> None:
        self._ctx.check_cancelled()

    def sanitize(self, text: str) -> str:
        return self._ctx.sanitize(text)

    def add_asset(self, asset: NormalizedAsset) -> NormalizedAsset:
        self._ops.append(("add_asset", (asset,), {}))
        return asset

    def resource(self, *args, **kwargs) -> None:
        self._ops.append(("resource", args, kwargs))

    def error(self, *args, **kwargs) -> None:
        self._ops.append(("error", args, kwargs))

    def limitation(self, text: str) -> None:
        self._ops.append(("limitation", (text,), {}))

    def flush(self) -> None:
        if self._flushed:
            return
        self._flushed = True
        for name, args, kwargs in self._ops:
            getattr(self._ctx, name)(*args, **kwargs)
        self._ops.clear()


class FixtureTransport:
    """Replays recorded probe results: {"endpoints": {"host:port": {...}}}."""

    def __init__(self, data: dict[str, Any]):
        self.data = data.get("endpoints", {})

    def port_open(self, host, port):
        return f"{host}:{port}" in self.data

    def tls_handshake(self, host, port, version, cipher, sni, verify=False):
        ep = self.data[f"{host}:{port}"]
        if verify:
            if ep.get("trusted", True):
                return {}
            err = ssl.SSLCertVerificationError(1, "verify failed")
            err.verify_message = ep.get("trust_error", "self-signed certificate")
            raise err
        label = {a: l for l, a in TLS_VERSIONS}.get(version)
        accepted = ep.get("versions", {})
        if label not in accepted:
            raise ssl.SSLError(1, "tlsv1 alert protocol version")
        if cipher and cipher not in accepted[label]:
            raise ssl.SSLError(1, "handshake failure")
        chain = [bytes.fromhex(h) for h in ep.get("chain_der_hex", [])]
        return {"version": label, "cipher": cipher or (accepted[label][0] if accepted[label] else None),
                "chain": chain}

    def local_ciphers(self, version):
        out: list[str] = []
        for ep in self.data.values():
            for suites in ep.get("versions", {}).values():
                out += suites
        return sorted(set(out))

    def ssh_kexinit(self, host, port):
        return self.data[f"{host}:{port}"].get("ssh")
