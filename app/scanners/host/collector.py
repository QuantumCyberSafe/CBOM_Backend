"""Host collector — certificates, key files, keystores and crypto configuration on a host.

Local paths are only scanned when inside ``SCAN_ALLOWED_LOCAL_ROOTS`` (server-side file read guard).
Remote hosts are scanned read-only over SFTP with strict host-key checking.
Private-key files are classified by header/public structure only (see key_files.py); PKCS#12 and Java
keystores are inventoried by type only — **no password guessing**.
"""
from __future__ import annotations

import io
import os
import stat
from pathlib import Path, PurePosixPath
from typing import Any, Iterator

from cryptography.hazmat.primitives.serialization import load_pem_public_key, load_ssh_public_key

from app.scanners.base import (BaseCollector, CollectionContext, CollectorUnavailable, CredentialValidationResult,
                               GENERIC_VALIDATION_MESSAGES, ValidationCheck, utcnow, validation_status_for)
from app.scanners.common import (certificate_asset, certificate_metadata, load_certificates, public_key_fingerprint,
                                 public_key_info, strip_private_key_blocks)
from app.scanners.host.config_assets import config_assets
from app.scanners.host.config_parser import is_config_file, parse_config
from app.scanners.host.key_files import classify_private_key_file
from app.schemas.asset import AssetLocation, KeyMetadata, NormalizedAsset
from app.schemas.enums import AssetType, CryptoPurpose, EvidenceStatus, Layer, Provider, ResourceStatus

CERT_EXT = {".pem", ".crt", ".cer", ".der", ".cert", ".ca-bundle"}
KEY_EXT = {".key", ".priv"}
P12_EXT = {".p12", ".pfx"}
JKS_EXT = {".jks", ".jceks", ".keystore", ".truststore", ".bks"}
SSH_KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "ssh_host_rsa_key", "ssh_host_ecdsa_key",
                 "ssh_host_ed25519_key", "ssh_host_dsa_key"}
SKIP_DIRS = {".git", "node_modules", "proc", "sys", "dev", "__pycache__", ".venv", "venv", "run"}
MAX_FILE_BYTES = 2 * 1024 * 1024


def path_within_allowed(path: str, allowed_roots: list[str]) -> bool:
    try:
        rp = Path(path).resolve()
    except OSError:
        return False
    for root in allowed_roots:
        try:
            rp.relative_to(Path(root).resolve())
            return True
        except (ValueError, OSError):
            continue
    return False


class LocalFS:
    remote = False

    def walk(self, root: str) -> Iterator[str]:
        for d, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            for f in files:
                yield os.path.join(d, f)

    def read(self, path: str, limit: int = MAX_FILE_BYTES) -> bytes | None:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        with open(path, "rb") as fh:
            return fh.read(limit)

    def mode(self, path: str) -> int | None:
        if os.name == "nt":
            return None  # POSIX permission bits are not meaningful on Windows
        return stat.S_IMODE(os.lstat(path).st_mode)

    def close(self):
        pass


class SFTPFS:
    remote = True

    def __init__(self, host: str, port: int, username: str, creds: dict[str, Any], known_host_key: str | None):
        try:
            import paramiko
        except ImportError as exc:
            raise CollectorUnavailable("paramiko is not installed") from exc
        self.cli = paramiko.SSHClient()
        if known_host_key:
            ktype, b64 = known_host_key.split()[:2]
            key = paramiko.PKey.from_type_string(ktype, __import__("base64").b64decode(b64))
            self.cli.get_host_keys().add(f"[{host}]:{port}" if port != 22 else host, ktype, key)
        else:
            self.cli.load_system_host_keys()
        self.cli.set_missing_host_key_policy(paramiko.RejectPolicy())
        pkey = None
        if creds.get("ssh_private_key"):
            pkey = _load_paramiko_key(paramiko, creds["ssh_private_key"], creds.get("ssh_private_key_passphrase"))
        self.cli.connect(host, port=port, username=username, pkey=pkey, password=creds.get("ssh_password"),
                         timeout=15, allow_agent=False, look_for_keys=False)
        self.sftp = self.cli.open_sftp()

    def walk(self, root: str) -> Iterator[str]:
        stack = [root]
        while stack:
            d = stack.pop()
            try:
                entries = self.sftp.listdir_attr(d)
            except OSError:
                continue
            for e in entries:
                p = str(PurePosixPath(d) / e.filename)
                if stat.S_ISDIR(e.st_mode or 0) and e.filename not in SKIP_DIRS:
                    stack.append(p)
                elif stat.S_ISREG(e.st_mode or 0):
                    yield p

    def read(self, path: str, limit: int = MAX_FILE_BYTES) -> bytes | None:
        st = self.sftp.lstat(path)
        if not stat.S_ISREG(st.st_mode or 0) or (st.st_size or 0) > limit:
            return None
        with self.sftp.open(path, "rb") as fh:
            return fh.read(limit)

    def mode(self, path: str) -> int | None:
        return stat.S_IMODE(self.sftp.lstat(path).st_mode or 0)

    def close(self):
        self.cli.close()


def _load_paramiko_key(paramiko, pem: str, passphrase: str | None):
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(pem), password=passphrase)
        except Exception:  # noqa: BLE001
            continue
    raise ValueError("unsupported SSH private key format")


class FixtureFS:
    """In-memory filesystem: {"files": {"/etc/ssl/a.pem": {"text"|"hex": ..., "mode": "0644"}}}."""
    remote = False

    def __init__(self, data: dict[str, Any]):
        self.files = data.get("files", {})

    def walk(self, root: str) -> Iterator[str]:
        for p in sorted(self.files):
            if p.startswith(root.rstrip("/") + "/") or p == root:
                yield p

    def read(self, path: str, limit: int = MAX_FILE_BYTES) -> bytes | None:
        f = self.files[path]
        return bytes.fromhex(f["hex"]) if "hex" in f else f.get("text", "").encode()

    def mode(self, path: str) -> int | None:
        m = self.files[path].get("mode")
        return int(m, 8) if m else None

    def close(self):
        pass


def _kind(path: str) -> str | None:
    base = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    ext = os.path.splitext(base)[1]
    if ext in P12_EXT:
        return "pkcs12"
    if ext in JKS_EXT:
        return "jks"
    if ext in CERT_EXT | KEY_EXT or base in SSH_KEY_NAMES or base.endswith(".pub"):
        return "crypto"
    if is_config_file(base):
        return "config"
    return None


class HostCollector(BaseCollector):
    provider = Provider.HOST
    collector_name = "host-collector"
    supported_auth_methods = ("local", "ssh_key", "ssh_password", "fixture")

    def default_client_factory(self):
        return None  # filesystem is opened per run

    def _open_fs(self):
        if self.auth_method == "fixture":
            from app.scanners.fakes import load_fixture
            return FixtureFS(load_fixture("host", self.settings.get("fixture_name")))
        if self.client_factory is not None:
            return self.client_factory
        if self.auth_method in ("ssh_key", "ssh_password"):
            s = self.settings
            return SFTPFS(s["host"], int(s.get("port", 22)), s["username"], self.credentials, s.get("known_host_key"))
        return LocalFS()

    def _allowed_roots(self) -> list[str]:
        return list(getattr(self.app_settings, "scan_allowed_local_roots", []) or [])

    def validate_credentials(self) -> CredentialValidationResult:
        if self.auth_method in ("local", "fixture"):
            if self.auth_method == "local":
                bad = [p for p in self.settings.get("paths", []) if not path_within_allowed(p, self._allowed_roots())]
                if bad:
                    return self._invalid("invalid_configuration",
                                         f"{len(bad)} path(s) are outside SCAN_ALLOWED_LOCAL_ROOTS")
            return CredentialValidationResult("host", "not_required", [ValidationCheck("paths_allowed", True)])
        try:
            fs = self._open_fs()
            fs.close()
            return CredentialValidationResult("host", "valid", [ValidationCheck("ssh_connect", True)],
                                              identity={"host": self.settings.get("host")})
        except Exception as exc:  # noqa: BLE001
            st = validation_status_for(exc)
            return self._invalid(st, GENERIC_VALIDATION_MESSAGES.get(st, "SSH connection failed"),
                                 [ValidationCheck("ssh_connect", False, GENERIC_VALIDATION_MESSAGES.get(st))])

    def collect(self, ctx: CollectionContext) -> None:
        host = self.settings.get("host") or "localhost"
        if self.auth_method == "local":
            allowed = self._allowed_roots()
            paths = []
            for p in self.settings.get("paths", []):
                if path_within_allowed(p, allowed):
                    paths.append(p)
                else:
                    ctx.resource("path", p, status=ResourceStatus.SKIPPED,
                                 detail="outside SCAN_ALLOWED_LOCAL_ROOTS", location=AssetLocation(host=host))
                    ctx.error("path_guard", "path is outside the server's allowed scan roots", resource_id=p,
                              error_type="invalid_configuration")
        else:
            paths = list(self.settings.get("paths", []))
        fs = ctx.call(self._open_fs, attempts=2)
        max_files = int(self.settings.get("max_files", 20000))
        scanned = 0
        try:
            for root in paths:
                ctx.resource("path", root, name=root, location=AssetLocation(host=host, file_path=root))
                for path in fs.walk(root):
                    ctx.check_cancelled()
                    kind = _kind(path)
                    if not kind:
                        continue
                    scanned += 1
                    if scanned > max_files:
                        ctx.limitation(f"Host: file limit of {max_files} reached; remaining files not scanned.")
                        return
                    try:
                        self._scan_file(ctx, fs, host, path, kind)
                    except Exception as exc:  # noqa: BLE001
                        ctx.error("scan_file", exc, resource_id=path)
                        ctx.resource("file", path, status=ResourceStatus.INACCESSIBLE, detail="file could not be read",
                                     location=AssetLocation(host=host, file_path=path))
        finally:
            fs.close()
        ctx.limitation("Host: PKCS#12 and Java keystores are inventoried by type only; contents are not "
                       "opened (no password guessing).")
        ctx.limitation("Host: configuration files show configured settings; the running service may differ "
                       "until reloaded.")

    def _scan_file(self, ctx: CollectionContext, fs: Any, host: str, path: str, kind: str) -> None:
        now = utcnow()
        loc = AssetLocation(host=host, file_path=path)
        file_id = f"{host}:{path}"
        data = fs.read(path)
        if data is None:
            ctx.resource("file", path, status=ResourceStatus.SKIPPED, detail="not a regular file or too large",
                         location=loc)
            return
        if kind == "config":
            obs = parse_config(path, data.decode("utf-8", errors="ignore"))
            for a in config_assets(obs, provider=Provider.HOST, collector=self.collector_name, base_location=loc,
                                   file_id=file_id, collection_time=now):
                ctx.add_asset(a)
            if obs:
                ctx.resource("config_file", path, location=loc)
            return
        if kind == "pkcs12":
            self._keystore(ctx, "PKCS12", loc, file_id, now)
            return
        if kind == "jks":
            ks = {b"\xfe\xed\xfe\xed": "JKS", b"\xce\xce\xce\xce": "JCEKS"}.get(data[:4], "PKCS12/BKS")
            self._keystore(ctx, ks, loc, file_id, now)
            return
        # private key blocks: classify then discard before any other parsing
        key_infos = classify_private_key_file(data) if b"PRIVATE KEY" in data else []
        public_data, _labels = strip_private_key_blocks(data)
        del data
        mode = None
        if key_infos:
            try:
                mode = fs.mode(path)
            except Exception:  # noqa: BLE001
                mode = None
        for i, info in enumerate(key_infos):
            ctx.add_asset(self._private_key_asset(info, loc, f"{file_id}#{i}", mode, now))
        for i, cert in enumerate(load_certificates(public_data)):
            meta = certificate_metadata(cert, None)
            ctx.add_asset(certificate_asset(meta, provider=Provider.HOST, collector=self.collector_name, location=loc,
                                            identity_scope=file_id, collection_time=now,
                                            evidence_source="X.509 certificate file", attributes={"storage": "file"}))
        if b"PUBLIC KEY" in public_data or path.endswith(".pub"):
            key = None
            try:
                key = load_pem_public_key(public_data) if b"BEGIN PUBLIC KEY" in public_data else \
                    load_ssh_public_key(public_data.strip().split(b"\n")[0])
            except Exception:  # noqa: BLE001
                key = None
            if key is not None:
                fam, size, curve = public_key_info(key)
                ctx.add_asset(NormalizedAsset(
                    asset_type=AssetType.KEY, asset_name=f"public key {os.path.basename(path)}",
                    identity=f"{file_id}|pub", algorithm=_alg_name(fam, size, curve), algorithm_family=_family(fam),
                    key_size=size, curve=curve, cryptographic_purpose=CryptoPurpose.AUTHENTICATION,
                    provider=Provider.HOST, affected_layer=Layer.HOST, location=loc,
                    key_metadata=KeyMetadata(key_type="public", storage="file",
                                             fingerprint=public_key_fingerprint(key)),
                    source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
                    evidence_source="public key file", collection_time=now,
                    observed_values={"algorithm": fam, "key_size": size, "curve": curve}))
        ctx.resource("file", path, location=loc)

    def _private_key_asset(self, info: dict, loc: AssetLocation, ident: str, mode: int | None, now) -> NormalizedAsset:
        fam, size, curve = info.get("family"), info.get("key_size"), info.get("curve")
        perms = f"{mode:04o}" if mode is not None else None
        return NormalizedAsset(
            asset_type=AssetType.KEY, asset_name=f"private key file {os.path.basename(loc.file_path or '')}",
            identity=f"{ident}|private", algorithm=_alg_name(fam, size, curve), algorithm_family=_family(fam),
            key_size=size, curve=curve, cryptographic_purpose=CryptoPurpose.UNKNOWN, provider=Provider.HOST,
            affected_layer=Layer.HOST, location=loc,
            key_metadata=KeyMetadata(key_type="private", storage="file", file_protection=info.get("protection"),
                                     file_permissions=perms),
            source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
            evidence_source="private key file header / public structure (key material not loaded)",
            collection_time=now,
            observed_values={"pem_label": info.get("pem_label"), "format": info.get("format"),
                             "protection": info.get("protection"), "file_permissions": perms,
                             "algorithm": fam, "key_size": size},
            attributes={"private_key_file": True, "world_or_group_readable":
                        bool(mode is not None and mode & 0o077)})

    def _keystore(self, ctx: CollectionContext, ks_type: str, loc: AssetLocation, file_id: str, now) -> None:
        ctx.add_asset(NormalizedAsset(
            asset_type=AssetType.KEYSTORE, asset_name=f"{ks_type} keystore {os.path.basename(loc.file_path or '')}",
            identity=f"{file_id}|keystore", cryptographic_purpose=CryptoPurpose.KEY_STORAGE, provider=Provider.HOST,
            affected_layer=Layer.HOST, location=loc, source_collector=self.collector_name,
            evidence_status=EvidenceStatus.OBSERVED, evidence_source="keystore file magic bytes / extension",
            collection_time=now, observed_values={"keystore_type": ks_type},
            attributes={"keystore_type": ks_type, "contents_inspected": False}))
        ctx.resource("keystore", loc.file_path or file_id, status=ResourceStatus.PARTIAL,
                     detail="keystore contents not inspected (password-protected)", location=loc)


def _family(fam: str | None) -> str | None:
    if fam in ("Ed25519", "Ed448", "X25519", "X448"):
        return "EC"
    return fam


def _alg_name(fam: str | None, size: int | None, curve: str | None) -> str | None:
    if fam == "RSA":
        return f"RSA-{size}" if size else "RSA"
    if fam == "EC":
        return f"ECDSA-{curve}" if curve else "ECDSA"
    return fam
