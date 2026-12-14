"""Database collector — PostgreSQL / MySQL server cryptographic configuration (read-only SQL).

Only server settings and the scanner's *own* session TLS parameters are read; no table data. Every
statement must match :data:`ALLOWED_STATEMENTS` (enforced by ``_read_only_execute``).
"""
from __future__ import annotations

import re
from typing import Any

from app.scanners.base import (BaseCollector, CollectionContext, CollectorUnavailable, CredentialValidationResult,
                               GENERIC_VALIDATION_MESSAGES, ValidationCheck, classify_error, utcnow,
                               validation_status_for)
from app.schemas.asset import AssetLocation, EncryptionConfiguration, NormalizedAsset, ProtocolDetails
from app.schemas.enums import AssetType, CryptoPurpose, EvidenceStatus, Exposure, Layer, Provider, ResourceStatus

PG_SETTINGS = ("ssl", "ssl_min_protocol_version", "ssl_max_protocol_version", "ssl_ciphers", "password_encryption")
MYSQL_VARIABLES = ("tls_version", "require_secure_transport", "ssl_cipher", "default_authentication_plugin",
                   "authentication_policy")

ALLOWED_STATEMENTS = (
    re.compile(r"^SELECT version\(\)$", re.I),
    re.compile(r"^SELECT name, setting FROM pg_settings WHERE name IN \(('[a-z_]+'(, )?)+\)$"),
    re.compile(r"^SELECT ssl, version, cipher, bits FROM pg_stat_ssl WHERE pid = pg_backend_pid\(\)$"),
    re.compile(r"^SHOW GLOBAL VARIABLES WHERE Variable_name IN \(('[a-z_]+'(, )?)+\)$"),
    re.compile(r"^SHOW SESSION STATUS WHERE Variable_name IN \('Ssl_version', 'Ssl_cipher'\)$"),
)


class ReadOnlyViolation(Exception):
    pass


def _read_only_execute(cursor: Any, sql: str) -> Any:
    if not any(rx.match(sql) for rx in ALLOWED_STATEMENTS):
        raise ReadOnlyViolation("statement not in read-only allow-list")
    return cursor.execute(sql)


def _in_list(names: tuple[str, ...]) -> str:
    return ", ".join(f"'{n}'" for n in names)


class DatabaseConnector:
    def __init__(self, settings: dict[str, Any], credentials: dict[str, Any]):
        self.s, self.creds = settings, credentials

    def connect(self):
        s = self.s
        if s["engine"] == "postgresql":
            try:
                import psycopg
            except ImportError as exc:
                raise CollectorUnavailable("psycopg is not installed") from exc
            conn = psycopg.connect(host=s["host"], port=s.get("port") or 5432, dbname=s.get("database") or "postgres",
                                   user=s["username"], password=self.creds.get("password"), connect_timeout=15,
                                   sslmode="require" if s.get("require_tls_for_scan", True) else "prefer",
                                   application_name="qsafe-cbom")
            conn.read_only = True
            return conn
        try:
            import pymysql
        except ImportError as exc:
            raise CollectorUnavailable("pymysql is not installed") from exc
        ssl = {"ssl": {}} if s.get("require_tls_for_scan", True) else {}
        return pymysql.connect(host=s["host"], port=s.get("port") or 3306, user=s["username"],
                               password=self.creds.get("password"), database=s.get("database"),
                               connect_timeout=15, read_timeout=30, **ssl)


class FixtureDatabaseConnector:
    def __init__(self, data: dict[str, Any]):
        self.data = data

    def connect(self):
        from app.scanners.fakes import FakeDbConnection
        return FakeDbConnection(self.data.get("queries", {}))


def _rows(cursor: Any) -> list[tuple]:
    return list(cursor.fetchall())


class DatabaseCollector(BaseCollector):
    provider = Provider.DATABASE
    collector_name = "database-collector"
    supported_auth_methods = ("password", "fixture")

    def default_client_factory(self):
        if self.auth_method == "fixture":
            from app.scanners.fakes import load_fixture
            return FixtureDatabaseConnector(load_fixture("database", self.settings.get("fixture_name")))
        return DatabaseConnector(self.settings, self.credentials)

    def validate_credentials(self) -> CredentialValidationResult:
        conn = None
        try:
            conn = self.client_factory.connect()
            cur = conn.cursor()
            _read_only_execute(cur, "SELECT version()")
            row = cur.fetchone()
            cur.close()
            return CredentialValidationResult("database", "valid", [ValidationCheck("connect", True),
                                                                    ValidationCheck("server_version", True)],
                                              identity={"engine": self.settings.get("engine"),
                                                        "server_version": str(row[0])[:80] if row else None})
        except Exception as exc:  # noqa: BLE001
            st = validation_status_for(exc)
            return self._invalid(st, GENERIC_VALIDATION_MESSAGES.get(st, "Validation failed"),
                                 [ValidationCheck("connect", False, GENERIC_VALIDATION_MESSAGES.get(st))])
        finally:
            _close(conn)

    def collect(self, ctx: CollectionContext) -> None:
        s = self.settings
        engine = s["engine"]
        endpoint = f"{s['host']}:{s.get('port') or (5432 if engine == 'postgresql' else 3306)}"
        base = AssetLocation(host=s["host"], port=s.get("port") or (5432 if engine == "postgresql" else 3306),
                             endpoint=endpoint, database=s.get("database"), service=engine,
                             resource=f"{engine}://{endpoint}")
        try:
            conn = ctx.call(lambda: self.client_factory.connect(), attempts=2)
        except CollectorUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001
            ctx.error("connect", exc, resource_id=base.resource)
            ctx.resource("database_server", base.resource, name=endpoint, status=ResourceStatus.INACCESSIBLE,
                         detail=f"connection failed ({classify_error(exc)})", location=base)
            return
        try:
            cur = conn.cursor()
            version = None
            try:
                _read_only_execute(cur, "SELECT version()")
                row = cur.fetchone()
                version = str(row[0])[:200] if row else None
            except Exception as exc:  # noqa: BLE001
                ctx.error("server version", exc, resource_id=base.resource)
            if engine == "postgresql":
                complete = self._postgres(ctx, cur, base, version)
            else:
                complete = self._mysql(ctx, cur, base, version)
            ctx.resource("database_server", base.resource, name=endpoint, location=base,
                         status=ResourceStatus.INSPECTED if complete else ResourceStatus.PARTIAL,
                         detail=None if complete else "some server settings were not readable")
        finally:
            _close(conn)
        ctx.limitation("Database: server settings and the scanner's own session TLS parameters are read. "
                       "Client authentication rules (pg_hba.conf), per-user authentication plugins and "
                       "stored-data encryption are not assessed.")

    # -------------------------------------------------------------- PostgreSQL --
    def _postgres(self, ctx, cur, base: AssetLocation, version: str | None) -> bool:
        now, complete = utcnow(), True
        settings: dict[str, str] = {}
        try:
            _read_only_execute(cur, f"SELECT name, setting FROM pg_settings WHERE name IN ({_in_list(PG_SETTINGS)})")
            settings = {str(r[0]): str(r[1]) for r in _rows(cur)}
        except Exception as exc:  # noqa: BLE001
            ctx.error("read pg_settings", exc, resource_id=base.resource)
            complete = False
        session = None
        try:
            _read_only_execute(cur, "SELECT ssl, version, cipher, bits FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
            r = cur.fetchone()
            if r:
                session = {"ssl": bool(r[0]) if not isinstance(r[0], str) else r[0].lower() in ("t", "true", "on"),
                           "version": r[1], "cipher": r[2], "bits": r[3]}
        except Exception as exc:  # noqa: BLE001
            ctx.error("read pg_stat_ssl", exc, resource_id=base.resource)
            complete = False
        common = dict(provider=Provider.DATABASE, affected_layer=Layer.DATABASE, source_collector=self.collector_name,
                      collection_time=now)
        if "ssl" in settings:
            enabled = settings["ssl"].lower() in ("on", "true", "1")
            minimum = settings.get("ssl_min_protocol_version")
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.PROTOCOL, asset_name=f"PostgreSQL TLS {base.endpoint}",
                identity=f"db|{base.resource}|tls", cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
                location=base, exposure=Exposure.NETWORK_REACHABLE,
                protocol=ProtocolDetails(name="tls", minimum_version=minimum,
                                         versions_accepted=[session["version"]] if session and session.get("version")
                                         else [],
                                         cipher_suites=[session["cipher"]] if session and session.get("cipher") else []),
                encryption_configuration=EncryptionConfiguration(enabled=enabled, scope="in-transit",
                                                                 minimum_tls_version=minimum,
                                                                 details={"ssl_ciphers": settings.get("ssl_ciphers"),
                                                                          "ssl_max_protocol_version":
                                                                              settings.get("ssl_max_protocol_version")}),
                evidence_status=EvidenceStatus.OBSERVED,
                evidence_source="pg_settings (ssl, ssl_min_protocol_version, ssl_ciphers); pg_stat_ssl (own session)",
                observed_values={**{k: settings.get(k) for k in PG_SETTINGS if k != "password_encryption"},
                                 "session_tls": session, "server_version": version},
                attributes={"session_tls_observed": bool(session and session.get("ssl"))}, **common))
        if "password_encryption" in settings:
            val = settings["password_encryption"].lower()
            md5 = val == "md5"
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.ALGORITHM, asset_name=f"PostgreSQL password_encryption={val}",
                identity=f"db|{base.resource}|password-encryption", algorithm="MD5" if md5 else
                "PBKDF2" if "scram" in val else val, algorithm_family="MD" if md5 else "PBKDF2" if "scram" in val
                else None, hash_algorithm="MD5" if md5 else "SHA-256" if "scram" in val else None,
                cryptographic_purpose=CryptoPurpose.PASSWORD_HASHING, location=base,
                evidence_status=EvidenceStatus.OBSERVED, evidence_source="pg_settings password_encryption",
                observed_values={"password_encryption": val}, **common))
        return complete

    # ------------------------------------------------------------------- MySQL --
    def _mysql(self, ctx, cur, base: AssetLocation, version: str | None) -> bool:
        now, complete = utcnow(), True
        variables: dict[str, str] = {}
        try:
            _read_only_execute(cur, f"SHOW GLOBAL VARIABLES WHERE Variable_name IN ({_in_list(MYSQL_VARIABLES)})")
            variables = {str(r[0]).lower(): str(r[1]) for r in _rows(cur)}
        except Exception as exc:  # noqa: BLE001
            ctx.error("read global variables", exc, resource_id=base.resource)
            complete = False
        session: dict[str, str] = {}
        try:
            _read_only_execute(cur, "SHOW SESSION STATUS WHERE Variable_name IN ('Ssl_version', 'Ssl_cipher')")
            session = {str(r[0]).lower(): str(r[1]) for r in _rows(cur)}
        except Exception as exc:  # noqa: BLE001
            ctx.error("read session TLS status", exc, resource_id=base.resource)
            complete = False
        common = dict(provider=Provider.DATABASE, affected_layer=Layer.DATABASE, source_collector=self.collector_name,
                      collection_time=now)
        if "tls_version" in variables or "require_secure_transport" in variables:
            versions = [v.strip() for v in (variables.get("tls_version") or "").split(",") if v.strip()]
            rst = (variables.get("require_secure_transport") or "").lower()
            required = rst in ("on", "1", "true")
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.PROTOCOL, asset_name=f"MySQL TLS {base.endpoint}",
                identity=f"db|{base.resource}|tls", cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
                location=base, exposure=Exposure.NETWORK_REACHABLE,
                protocol=ProtocolDetails(name="tls", versions_accepted=versions,
                                         cipher_suites=[session["ssl_cipher"]] if session.get("ssl_cipher") else []),
                encryption_configuration=EncryptionConfiguration(
                    enabled=True if required else None, scope="in-transit",
                    details={"require_secure_transport": rst or None, "tls_optional": not required,
                             "ssl_cipher": variables.get("ssl_cipher") or None}),
                evidence_status=EvidenceStatus.OBSERVED,
                evidence_source="SHOW GLOBAL VARIABLES (tls_version, require_secure_transport); "
                                "SHOW SESSION STATUS (Ssl_version, Ssl_cipher)",
                observed_values={"tls_version": variables.get("tls_version"), "require_secure_transport": rst,
                                 "session_tls": session or None, "server_version": version},
                attributes={"session_tls_observed": bool(session.get("ssl_version"))}, **common))
        plugin = variables.get("default_authentication_plugin") or variables.get("authentication_policy")
        if plugin:
            p = plugin.split(",")[0].strip().strip("*").strip() or plugin
            alg = {"mysql_native_password": "SHA-1", "caching_sha2_password": "SHA-256",
                   "sha256_password": "SHA-256"}.get(p)
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.ALGORITHM, asset_name=f"MySQL default authentication plugin {p}",
                identity=f"db|{base.resource}|auth-plugin", algorithm=alg, hash_algorithm=alg,
                algorithm_family="SHA" if alg else None, cryptographic_purpose=CryptoPurpose.PASSWORD_HASHING,
                location=base, evidence_status=EvidenceStatus.OBSERVED,
                evidence_source="SHOW GLOBAL VARIABLES default_authentication_plugin/authentication_policy",
                observed_values={"plugin": p}, attributes={"auth_plugin": p}, **common))
        return complete


def _close(conn: Any) -> None:
    if conn is not None:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass
