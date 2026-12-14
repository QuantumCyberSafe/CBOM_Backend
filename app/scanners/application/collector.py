"""Application collector: source code, dependency manifests, in-repo config and certificate files.

Repositories are cloned read-only (shallow, hooks disabled, no submodules, no file:// protocol) into a
temporary directory that is deleted after the scan. Local paths must be inside SCAN_ALLOWED_LOCAL_ROOTS.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from app.core.redaction import redact_text
from app.engine.algorithms import identify, normalize_tls_version
from app.scanners.application.rules import (CRYPTO_LIBS, LIBRARY_PQC_SUPPORT, NAME_MAP, PLACEHOLDER, PROTO_MAP, RULES,
                                            SECRET_PATTERNS, SECURITY_CONTEXT, SRC_EXT, WEAK_RANDOM)
from app.scanners.base import BaseCollector, CollectionContext, CredentialValidationResult, ValidationCheck, utcnow
from app.scanners.common import algorithm_asset, certificate_asset, certificate_metadata, load_certificates, \
    strip_private_key_blocks
from app.scanners.host.collector import path_within_allowed
from app.scanners.host.config_assets import config_assets
from app.scanners.host.config_parser import is_config_file, parse_config
from app.schemas.asset import AssetLocation, KeyMetadata, NormalizedAsset, ProtocolDetails
from app.schemas.enums import AssetType, CryptoPurpose, EvidenceStatus, Layer, Provider, ResourceStatus

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", ".idea", "vendor",
             ".tox", ".mypy_cache"}
NON_PRODUCTION = re.compile(r"(^|/)(tests?|spec|__tests__|examples?|samples?|docs?|fixtures?|mocks?)(/|$)", re.I)
CERT_EXT = {".pem", ".crt", ".cer", ".der"}
MANIFESTS = {"requirements.txt", "pyproject.toml", "package.json", "pom.xml", "build.gradle", "build.gradle.kts",
             "go.mod", "cargo.toml", "gemfile", "composer.json", "packages.config"}


def _enclosing_function(lines: list[str], idx: int) -> str | None:
    rx = re.compile(r"^\s*(?:async\s+)?def\s+(\w+)|^\s*(?:public|private|protected|static|\s)*[\w<>\[\],\s]+\s+(\w+)"
                    r"\s*\([^;]*\)\s*(?:throws [\w., ]+)?\{|^\s*func\s+(?:\([^)]*\)\s*)?(\w+)|"
                    r"^\s*(?:export\s+)?(?:async\s+)?function\s+(\w+)")
    for i in range(idx, max(-1, idx - 200), -1):
        m = rx.match(lines[i])
        if m:
            return next((g for g in m.groups() if g), None)
    return None


def _module(rel: str) -> str | None:
    p = rel.replace("\\", "/")
    if p.endswith(".py"):
        return p[:-3].replace("/", ".").removesuffix(".__init__")
    return None


class ApplicationCollector(BaseCollector):
    provider = Provider.APPLICATION
    collector_name = "application-collector"
    supported_auth_methods = ("none", "git_token", "fixture")

    def default_client_factory(self):
        return None

    def _allowed_roots(self) -> list[str]:
        return list(getattr(self.app_settings, "scan_allowed_local_roots", []) or [])

    def validate_credentials(self) -> CredentialValidationResult:
        checks = []
        for p in self.settings.get("local_paths") or []:
            ok = path_within_allowed(p, self._allowed_roots())
            checks.append(ValidationCheck("local_path_allowed", ok, None if ok else "outside allowed roots"))
        for repo in self.settings.get("git_repositories") or []:
            try:
                r = self._git(["ls-remote", "--heads", repo["url"]], timeout=60)
                checks.append(ValidationCheck("git_ls_remote", r.returncode == 0,
                                              None if r.returncode == 0 else "repository not accessible"))
            except Exception:  # noqa: BLE001
                checks.append(ValidationCheck("git_ls_remote", False, "git unavailable or repository unreachable"))
        status = "valid" if all(c.passed for c in checks) else "invalid_configuration"
        if status == "valid" and self.auth_method == "none":
            status = "not_required"
        return CredentialValidationResult("application", status, checks)

    # -------------------------------------------------------------------- git --
    def _git(self, args: list[str], cwd: str | None = None, timeout: int = 300) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if k in ("PATH", "SYSTEMROOT", "HOME", "TMP", "TEMP")}
        env.update(GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="echo", GCM_INTERACTIVE="never")
        token = self.credentials.get("git_token")
        if token:  # passed via env-config (not argv) so it is not visible in the process list
            env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraHeader",
                       GIT_CONFIG_VALUE_0=f"Authorization: Bearer {token}")
        base = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never",
                "-c", "protocol.ext.allow=never", "-c", "core.symlinks=false"]
        return subprocess.run(base + args, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)

    # ---------------------------------------------------------------- collect --
    def collect(self, ctx: CollectionContext) -> None:
        if self.auth_method == "fixture":
            from app.scanners.fakes import FIXTURE_DIR
            fname = (self.settings.get("fixture_name") or "repo").replace("/", "").replace("\\", "").replace("..", "")
            fixture = FIXTURE_DIR / "application" / (fname or "repo")
            self._scan_tree(ctx, fixture, repository=f"fixture://{fixture.name}")
            return
        allowed = self._allowed_roots()
        for p in self.settings.get("local_paths") or []:
            if not path_within_allowed(p, allowed):
                ctx.resource("source_path", p, status=ResourceStatus.SKIPPED, detail="outside SCAN_ALLOWED_LOCAL_ROOTS")
                ctx.error("path_guard", "path is outside the server's allowed scan roots", resource_id=p,
                          error_type="invalid_configuration")
                continue
            self._scan_tree(ctx, Path(p), repository=f"file://{Path(p).resolve().as_posix()}")
        timeout = int(getattr(self.app_settings, "git_clone_timeout_seconds", 300))
        for repo in self.settings.get("git_repositories") or []:
            ctx.check_cancelled()
            url, ref = repo["url"], repo.get("ref")
            tmp = tempfile.mkdtemp(prefix="qsafe-repo-")
            try:
                args = ["clone", "--depth", "1", "--no-recurse-submodules", "--single-branch"]
                if ref:
                    args += ["--branch", ref]
                r = self._git(args + ["--", url, os.path.join(tmp, "repo")], timeout=timeout)
                if r.returncode != 0:
                    ctx.error("git_clone", ctx.sanitize(r.stderr.strip()[-300:]) or "clone failed", resource_id=url,
                              error_type="network_error")
                    ctx.resource("repository", url, status=ResourceStatus.INACCESSIBLE, detail="clone failed",
                                 location=AssetLocation(repository=url))
                    continue
                commit = self._git(["rev-parse", "HEAD"], cwd=os.path.join(tmp, "repo"), timeout=30).stdout.strip()
                self._scan_tree(ctx, Path(tmp, "repo"), repository=url, commit=commit or None)
            except subprocess.TimeoutExpired:
                ctx.error("git_clone", "clone timed out", resource_id=url, error_type="transient")
                ctx.resource("repository", url, status=ResourceStatus.INACCESSIBLE, detail="clone timed out",
                             location=AssetLocation(repository=url))
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
        ctx.limitation("Application: static analysis identifies cryptographic API usage; it cannot prove the "
                       "code path is executed in production or determine runtime-configured algorithms.")
        ctx.limitation("Application: dependency versions are inventoried; known-vulnerability (CVE) matching "
                       "is not performed.")

    def _scan_tree(self, ctx: CollectionContext, root: Path, repository: str, commit: str | None = None) -> None:
        max_files = int(self.settings.get("max_files", 50000))
        max_bytes = int(self.settings.get("max_file_bytes", 1_000_000))
        count = 0
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                ctx.check_cancelled()
                p = Path(dirpath, fn)
                try:
                    if p.is_symlink() or p.stat().st_size > max_bytes:
                        continue
                except OSError:
                    continue
                count += 1
                if count > max_files:
                    ctx.limitation(f"Application: file limit {max_files} reached for {repository}.")
                    ctx.resource("repository", repository, status=ResourceStatus.PARTIAL, detail="file limit reached",
                                 location=AssetLocation(repository=repository))
                    return
                rel = p.relative_to(root).as_posix()
                try:
                    self._scan_file(ctx, p, rel, repository)
                except Exception as exc:  # noqa: BLE001
                    ctx.error("scan_file", exc, resource_id=f"{repository}/{rel}")
        ctx.resource("repository", repository, name=repository,
                     location=AssetLocation(repository=repository),
                     detail=f"commit {commit}" if commit else None)

    def _scan_file(self, ctx: CollectionContext, p: Path, rel: str, repo: str) -> None:
        now = utcnow()
        ext = p.suffix.lower()
        low = p.name.lower()
        nonprod = bool(NON_PRODUCTION.search(rel))
        base_loc = AssetLocation(repository=repo, file_path=rel, module=_module(rel))
        if ext in SRC_EXT:
            self._scan_source(ctx, p, rel, repo, ext, nonprod, now)
        if low in MANIFESTS or (low.startswith("requirements") and low.endswith(".txt")) or low.endswith(".csproj"):
            self._scan_manifest(ctx, p, rel, repo, now)
        if is_config_file(low):
            text = p.read_text(errors="ignore")
            for a in config_assets(parse_config(rel, text), provider=Provider.APPLICATION,
                                   collector=self.collector_name, base_location=base_loc,
                                   file_id=f"{repo}|{rel}", collection_time=now):
                a.attributes["non_production_path"] = nonprod
                ctx.add_asset(a)
        if ext in CERT_EXT:
            data = p.read_bytes()
            if b"PRIVATE KEY" in data:
                ctx.add_asset(self._embedded_key(base_loc, f"{repo}|{rel}|keyfile", "private key file committed to "
                                                 "repository", nonprod, now))
            public, _ = strip_private_key_blocks(data)
            for cert in load_certificates(public):
                meta = certificate_metadata(cert)
                a = certificate_asset(meta, provider=Provider.APPLICATION, collector=self.collector_name,
                                      location=base_loc, identity_scope=f"{repo}|{rel}", collection_time=now,
                                      evidence_source="certificate file in repository",
                                      evidence_status=EvidenceStatus.STATIC_ANALYSIS,
                                      attributes={"storage": "repository", "non_production_path": nonprod})
                ctx.add_asset(a)

    def _scan_source(self, ctx, p: Path, rel: str, repo: str, ext: str, nonprod: bool, now) -> None:
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return
        for i, line in enumerate(lines):
            if len(line) > 2000:
                continue
            for rule in RULES:
                if ext not in rule.exts:
                    continue
                for m in rule.pattern.finditer(line):
                    groups = [NAME_MAP.get(g, g) for g in m.groups() if g]
                    if rule.template:
                        raw = rule.template.format(*groups) if "{" in rule.template and groups else rule.template
                    else:
                        raw = groups[0] if groups else m.group(0)
                    raw = NAME_MAP.get(raw, raw)
                    self._emit(ctx, rule, raw, repo, rel, i, lines, nonprod, now)
            for rx, why in SECRET_PATTERNS:
                sm = rx.search(line)
                if sm and not (sm.groups() and PLACEHOLDER.search(sm.group(1) or "")):
                    loc = AssetLocation(repository=repo, file_path=rel, line_number=i + 1, module=_module(rel),
                                        function=_enclosing_function(lines, i))
                    ctx.add_asset(self._embedded_key(loc, f"{repo}|{rel}|{i + 1}|secret", why, nonprod, now,
                                                     length=len(sm.group(1)) if sm.groups() else None))
            for exts, rx in WEAK_RANDOM:
                if ext in exts and rx.search(line) and SECURITY_CONTEXT.search(line):
                    loc = AssetLocation(repository=repo, file_path=rel, line_number=i + 1, module=_module(rel),
                                        function=_enclosing_function(lines, i))
                    ctx.add_asset(NormalizedAsset(
                        asset_type=AssetType.ALGORITHM, asset_name=f"non-cryptographic RNG at {rel}:{i + 1}",
                        identity=f"{repo}|{rel}|{i + 1}|weak-rng", algorithm="NON-CSPRNG", algorithm_family="PRNG",
                        cryptographic_purpose=CryptoPurpose.RANDOM_GENERATION, provider=Provider.APPLICATION,
                        affected_layer=Layer.APPLICATION, location=loc, source_collector=self.collector_name,
                        evidence_status=EvidenceStatus.STATIC_ANALYSIS,
                        evidence_source="static analysis: non-cryptographic RNG near security-sensitive identifier",
                        collection_time=now, observed_values={"snippet": redact_text(line.strip())[:160]},
                        attributes={"weak_random": True, "heuristic": True, "non_production_path": nonprod,
                                    "confidence": "low"}))

    def _emit(self, ctx, rule, raw: str, repo, rel, i, lines, nonprod, now) -> None:
        loc = AssetLocation(repository=repo, file_path=rel, line_number=i + 1, module=_module(rel),
                            function=_enclosing_function(lines, i))
        snippet = redact_text(lines[i].strip())[:160]
        attrs = {"rule_id": rule.id, "non_production_path": nonprod, "confidence": rule.confidence}
        if rule.kind == "protocol":
            if raw == "TLS-INSECURE-SKIP-VERIFY":
                ctx.add_asset(NormalizedAsset(
                    asset_type=AssetType.PROTOCOL, asset_name=f"TLS verification disabled at {rel}:{i + 1}",
                    identity=f"{repo}|{rel}|{i + 1}|tls-noverify", cryptographic_purpose=CryptoPurpose.AUTHENTICATION,
                    provider=Provider.APPLICATION, affected_layer=Layer.APPLICATION, location=loc,
                    protocol=ProtocolDetails(name="tls"), source_collector=self.collector_name,
                    evidence_status=EvidenceStatus.STATIC_ANALYSIS, evidence_source="static analysis (source code pattern)",
                    collection_time=now, observed_values={"snippet": snippet},
                    attributes={**attrs, "certificate_verification_disabled": True}))
                return
            v = PROTO_MAP.get(raw, normalize_tls_version(raw))
            if not v:
                return
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.PROTOCOL, asset_name=f"{v} configured in code at {rel}:{i + 1}",
                identity=f"{repo}|{rel}|{i + 1}|proto|{v}", cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
                provider=Provider.APPLICATION, affected_layer=Layer.APPLICATION, location=loc,
                protocol=ProtocolDetails(name="tls", versions_accepted=[v],
                                         minimum_version=v if rule.id == "go-tls-min" else None),
                source_collector=self.collector_name, evidence_status=EvidenceStatus.STATIC_ANALYSIS,
                evidence_source="static analysis (source code pattern)", collection_time=now,
                observed_values={"snippet": snippet, "protocol": v}, attributes=attrs))
            return
        name = raw
        if rule.kind == "jwt":
            name = "JWT-none" if raw.lower() == "none" else raw.upper()
        prof = identify(name)
        if not prof.recognized and rule.kind != "jwt":
            # Unknown names are still inventoried, honestly marked unknown.
            pass
        ctx.add_asset(algorithm_asset(
            name, provider=Provider.APPLICATION, collector=self.collector_name, location=loc,
            identity=f"{repo}|{rel}|{i + 1}|{prof.name}", collection_time=now,
            evidence_source="static analysis (source code pattern)", evidence_status=EvidenceStatus.STATIC_ANALYSIS,
            purpose=rule.purpose if rule.purpose != CryptoPurpose.UNKNOWN else None,
            observed={"snippet": snippet}, attributes={**attrs, "jwt": rule.kind == "jwt"}))

    def _embedded_key(self, loc: AssetLocation, ident: str, why: str, nonprod: bool, now, length: int | None = None
                      ) -> NormalizedAsset:
        return NormalizedAsset(
            asset_type=AssetType.KEY, asset_name=f"{why} ({loc.file_path}{':' + str(loc.line_number) if loc.line_number else ''})",
            identity=ident, cryptographic_purpose=CryptoPurpose.UNKNOWN, provider=Provider.APPLICATION,
            affected_layer=Layer.APPLICATION, location=loc,
            key_metadata=KeyMetadata(key_type="private" if "private" in why else "secret", storage="source_code",
                                     file_protection="unencrypted"),
            source_collector=self.collector_name, evidence_status=EvidenceStatus.STATIC_ANALYSIS,
            evidence_source="static analysis: secret pattern (value not recorded)", collection_time=now,
            observed_values={"pattern": why, "value_length": length, "value_recorded": False},
            attributes={"hardcoded_key": True, "non_production_path": nonprod})

    def _scan_manifest(self, ctx, p: Path, rel: str, repo: str, now) -> None:
        low = p.name.lower()
        text = p.read_text(errors="ignore")
        deps: list[tuple[str, str]] = []
        eco = None
        if low.startswith("requirements") and low.endswith(".txt"):
            eco = "pypi"
            for line in text.splitlines():
                m = re.match(r"\s*([A-Za-z0-9_.\-]+)\s*(?:[=<>~!]=?\s*([\w.*]+))?", line)
                if m and not line.strip().startswith("#"):
                    deps.append((m.group(1).lower(), m.group(2) or ""))
        elif low == "package.json":
            eco = "npm"
            try:
                j = json.loads(text)
                for sec in ("dependencies", "devDependencies"):
                    deps += [(k.lower(), str(v).lstrip("^~")) for k, v in (j.get(sec) or {}).items()]
            except json.JSONDecodeError:
                pass
        elif low == "pom.xml":
            eco = "maven"
            deps += [(m.group(1).lower(), m.group(2) or "") for m in
                     re.finditer(r"<artifactId>([^<]+)</artifactId>\s*(?:<version>([^<]+)</version>)?", text)]
        elif low in ("build.gradle", "build.gradle.kts"):
            eco = "maven"
            deps += [(m.group(1).lower(), m.group(2)) for m in
                     re.finditer(r"['\"][\w.\-]+:([\w.\-]+):([\w.\-]+)['\"]", text)]
        elif low == "go.mod":
            eco = "golang"
            deps += [(m.group(1), m.group(2)) for m in re.finditer(r"^\s*([\w./\-]+)\s+(v[\w.\-+]+)", text, re.M)]
        elif low == "cargo.toml":
            eco = "cargo"
            deps += [(m.group(1), m.group(2) or m.group(3) or "") for m in re.finditer(
                r"^([\w\-]+)\s*=\s*(?:\"([^\"]+)\"|\{[^}]*version\s*=\s*\"([^\"]+)\")", text, re.M)]
        elif low.endswith(".csproj") or low == "packages.config":
            eco = "nuget"
            deps += [(m.group(1).lower(), m.group(2)) for m in
                     re.finditer(r"(?:Include|id)=\"([^\"]+)\"\s+[Vv]ersion=\"([^\"]+)\"", text)]
        elif low in ("pyproject.toml", "gemfile", "composer.json"):
            eco = {"pyproject.toml": "pypi", "gemfile": "gem", "composer.json": "composer"}[low]
            for lib in CRYPTO_LIBS:
                if re.search(rf"['\"\s]{re.escape(lib)}['\"\s=<>~^]", text, re.I):
                    deps.append((lib, ""))
        for name, ver in deps:
            if name not in CRYPTO_LIBS and name.split("/")[-1] not in CRYPTO_LIBS:
                continue
            support = LIBRARY_PQC_SUPPORT.get(name)
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.LIBRARY, asset_name=name, identity=f"{repo}|{rel}|lib|{name}",
                provider=Provider.APPLICATION, affected_layer=Layer.APPLICATION,
                location=AssetLocation(repository=repo, file_path=rel, library=name),
                source_collector=self.collector_name, evidence_status=EvidenceStatus.CONFIGURED,
                evidence_source=f"dependency manifest {p.name}", collection_time=now,
                observed_values={"library": name, "version": ver or None},
                attributes={"version": ver or None, "ecosystem": eco,
                            "purl": f"pkg:{eco}/{name}" + (f"@{ver}" if ver and re.match(r"^[\w.\-+]+$", ver) else ""),
                            "pqc_capable_from_version": support[0] if support else None,
                            "pqc_support_note": support[1] if support else None}))
