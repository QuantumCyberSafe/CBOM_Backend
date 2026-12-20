"""Snowflake collector — account-level cryptographic metadata only (read-only SQL).

Statements are restricted to an allow-list of SELECT / SHOW statements and are enforced by
``_read_only_execute``. Table data is never read. Observed facts (parameters, CMK status, stage
inventory) are distinguished from Snowflake-documented behaviour (default AES-256 encryption,
TLS 1.2+ transport) through ``evidence_status``.
"""
from __future__ import annotations

import re
from typing import Any

from app.scanners.base import (BaseCollector, CollectionContext, CollectorUnavailable, CredentialValidationResult,
                               GENERIC_VALIDATION_MESSAGES, ValidationCheck, classify_error, utcnow,
                               validation_status_for)
from app.schemas.asset import AssetLocation, EncryptionConfiguration, NormalizedAsset, ProtocolDetails, RotationPolicy
from app.schemas.enums import AssetType, CryptoPurpose, EvidenceStatus, Exposure, Layer, Provider, ResourceStatus

ALLOWED_STATEMENTS = (
    re.compile(r"^SELECT CURRENT_ACCOUNT\(\), CURRENT_REGION\(\), CURRENT_ROLE\(\), CURRENT_USER\(\)$"),
    re.compile(r"^SHOW PARAMETERS IN ACCOUNT$"),
    re.compile(r"^SELECT SYSTEM\$GET_CMK_INFO\(\)$"),
    re.compile(r"^SHOW STAGES IN ACCOUNT$"),
    # threat telemetry: aggregated failed logins (ACCOUNT_USAGE view, read-only)
    re.compile(r"^SELECT USER_NAME, CLIENT_IP, ERROR_CODE, COUNT\(\*\) AS EVENTS, MIN\(EVENT_TIMESTAMP\) AS FIRST_SEEN, "
               r"MAX\(EVENT_TIMESTAMP\) AS LAST_SEEN FROM SNOWFLAKE\.ACCOUNT_USAGE\.LOGIN_HISTORY WHERE "
               r"EVENT_TIMESTAMP >= DATEADD\('hour', -\d{1,4}, CURRENT_TIMESTAMP\(\)\) AND IS_SUCCESS = 'NO' "
               r"GROUP BY USER_NAME, CLIENT_IP, ERROR_CODE ORDER BY EVENTS DESC LIMIT \d{1,5}$"),
)
CRYPTO_PARAMETERS = {"CLIENT_ENCRYPTION_KEY_SIZE", "PERIODIC_DATA_REKEYING"}
DOC_ENCRYPTION = "https://docs.snowflake.com/en/user-guide/security-encryption-end-to-end"
DOC_KEY_MGMT = "https://docs.snowflake.com/en/user-guide/security-encryption-manage"


class ReadOnlyViolation(Exception):
    pass


def _read_only_execute(cursor: Any, sql: str) -> Any:
    if not any(rx.match(sql) for rx in ALLOWED_STATEMENTS):
        raise ReadOnlyViolation("statement not in read-only allow-list")
    return cursor.execute(sql)


def _rows(cursor: Any) -> list[dict[str, Any]]:
    cols = [str(d[0]).lower() for d in (cursor.description or [])]
    return [dict(zip(cols, r)) for r in cursor.fetchall()]


class SnowflakeConnector:
    def __init__(self, auth_method: str, credentials: dict[str, Any], settings: dict[str, Any]):
        self.auth_method, self.creds, self.settings = auth_method, credentials, settings

    def connect(self):
        try:
            import snowflake.connector
        except ImportError as exc:
            raise CollectorUnavailable("snowflake-connector-python is not installed") from exc
        kw: dict[str, Any] = {"account": self.settings["account"], "user": self.settings["user"],
                              "login_timeout": int(self.settings.get("login_timeout", 20)),
                              "application": "qsafe-cbom", "client_session_keep_alive": False,
                              "ocsp_fail_open": False}
        for k in ("role", "warehouse"):
            if self.settings.get(k):
                kw[k] = self.settings[k]
        if self.auth_method == "password":
            kw["password"] = self.creds["password"]
        elif self.auth_method == "key_pair":
            from cryptography.hazmat.primitives import serialization
            passphrase = self.creds.get("private_key_passphrase")
            key = serialization.load_pem_private_key(self.creds["private_key_pem"].encode(),
                                                     password=passphrase.encode() if passphrase else None)
            kw["private_key"] = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption())
        elif self.auth_method == "oauth":
            kw["authenticator"] = "oauth"
            kw["token"] = self.creds["oauth_token"]
        return snowflake.connector.connect(**kw)


class FixtureSnowflakeConnector:
    def __init__(self, data: dict[str, Any]):
        from app.scanners.fakes import FakeDbConnection
        self.connection = FakeDbConnection(data.get("queries", {}))

    def connect(self):
        return self.connection


def assess_cmk_message(message: str) -> tuple[str, str]:
    """Classify SYSTEM$GET_CMK_INFO() output -> (tri_secret_state, summary). Raw output is not retained."""
    low = message.lower()
    if "not been pre-registered" in low or "not pre-registered" in low or "no cmk" in low:
        return "not_configured", "No customer-managed key is registered (Tri-Secret Secure not in use)."
    if "activated" in low and "not activated" not in low and "not been activated" not in low:
        return "enabled", "Customer-managed key is activated for Tri-Secret Secure."
    if "not been pre-registered" in low:
        return "not_configured", "No customer-managed key is registered (Tri-Secret Secure not in use)."
    if "pre-registered" in low:
        return "registered_not_activated", "A customer-managed key is pre-registered; activation not confirmed."
    return "unknown", "CMK status returned but could not be classified."


class SnowflakeCollector(BaseCollector):
    provider = Provider.SNOWFLAKE
    collector_name = "snowflake-collector"
    supported_auth_methods = ("password", "key_pair", "oauth", "fixture")

    def default_client_factory(self):
        if self.auth_method == "fixture":
            from app.scanners.fakes import load_fixture
            return FixtureSnowflakeConnector(load_fixture("snowflake", self.settings.get("fixture_name")))
        return SnowflakeConnector(self.auth_method, self.credentials, self.settings)

    def validate_credentials(self) -> CredentialValidationResult:
        conn = None
        try:
            conn = self.client_factory.connect()
            cur = conn.cursor()
            _read_only_execute(cur, "SELECT CURRENT_ACCOUNT(), CURRENT_REGION(), CURRENT_ROLE(), CURRENT_USER()")
            row = cur.fetchone() or (None, None, None, None)
            cur.close()
            return CredentialValidationResult("snowflake", "valid", [ValidationCheck("connect", True),
                                                                     ValidationCheck("account_context", True)],
                                              identity={"account": row[0], "role": row[2]})
        except Exception as exc:  # noqa: BLE001
            st = validation_status_for(exc)
            return self._invalid(st, GENERIC_VALIDATION_MESSAGES.get(st, "Validation failed"),
                                 [ValidationCheck("connect", False, GENERIC_VALIDATION_MESSAGES.get(st))])
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass

    def collect(self, ctx: CollectionContext) -> None:
        conn = ctx.call(lambda: self.client_factory.connect(), attempts=2)
        try:
            self._collect(ctx, conn)
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass

    def _collect(self, ctx: CollectionContext, conn: Any) -> None:
        account = self.settings.get("account")
        region = role = None
        cur = conn.cursor()
        try:
            _read_only_execute(cur, "SELECT CURRENT_ACCOUNT(), CURRENT_REGION(), CURRENT_ROLE(), CURRENT_USER()")
            row = cur.fetchone() or (None, None, None, None)
            account, region, role = row[0] or account, row[1], row[2]
        except Exception as exc:  # noqa: BLE001
            ctx.error("account_context", exc)
        finally:
            cur.close()
        base = AssetLocation(account=account, region=region, service="Snowflake")
        ctx.resource("account", f"snowflake://{account}", name=account, location=base)
        now = utcnow()

        # ---- documented baseline (never presented as a live per-object inspection)
        ctx.add_asset(NormalizedAsset(
            asset_type=AssetType.ENCRYPTION_CONFIGURATION, asset_name="Snowflake-managed encryption at rest",
            identity=f"snowflake|{account}|data-at-rest", algorithm="AES-256", algorithm_family="AES", key_size=256,
            cryptographic_purpose=CryptoPurpose.DATA_AT_REST, provider=Provider.SNOWFLAKE,
            affected_layer=Layer.SNOWFLAKE, location=base,
            encryption_configuration=EncryptionConfiguration(enabled=True, scope="data-at-rest",
                                                             key_management="provider_managed",
                                                             details={"key_hierarchy": "hierarchical, HSM-rooted"}),
            rotation_policy=RotationPolicy(status="enabled", rotation_interval_days=30,
                                           source="Snowflake-managed keys are rotated every 30 days (documentation)"),
            source_collector=self.collector_name, evidence_status=EvidenceStatus.PROVIDER_DOCUMENTED,
            evidence_source=DOC_KEY_MGMT, collection_time=now,
            observed_values={"documented": "All customer data encrypted with AES-256; keys rotated every 30 days"}))
        ctx.add_asset(NormalizedAsset(
            asset_type=AssetType.PROTOCOL, asset_name="Snowflake client connectivity TLS",
            identity=f"snowflake|{account}|tls", cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
            provider=Provider.SNOWFLAKE, affected_layer=Layer.SNOWFLAKE, location=base, exposure=Exposure.INTERNET,
            protocol=ProtocolDetails(name="tls", minimum_version="TLS1.2"),
            source_collector=self.collector_name, evidence_status=EvidenceStatus.PROVIDER_DOCUMENTED,
            evidence_source=DOC_ENCRYPTION, collection_time=now,
            observed_values={"documented": "Snowflake requires TLS 1.2 or higher for client connections"}))

        # ---- account parameters (observed)
        seen: set[str] = set()
        cur = conn.cursor()
        try:
            _read_only_execute(cur, "SHOW PARAMETERS IN ACCOUNT")
            for row in _rows(cur):
                key = str(row.get("key") or "").upper()
                if key not in CRYPTO_PARAMETERS:
                    continue
                seen.add(key)
                self._parameter_asset(ctx, base, key, row, now)
            ctx.resource("account_parameters", f"snowflake://{account}/parameters", location=base)
        except Exception as exc:  # noqa: BLE001
            ctx.error("SHOW PARAMETERS IN ACCOUNT", exc)
            ctx.resource("account_parameters", f"snowflake://{account}/parameters", status=ResourceStatus.INACCESSIBLE,
                         detail=f"Account parameters not readable ({classify_error(exc)})", location=base)
        finally:
            cur.close()
        for missing in sorted(CRYPTO_PARAMETERS - seen):
            ctx.resource("account_parameter", f"snowflake://{account}/parameters/{missing}", name=missing,
                         status=ResourceStatus.PARTIAL, detail="Parameter not returned for the active role",
                         location=base.model_copy(update={"account_parameter": missing}))

        # ---- Tri-Secret Secure / CMK (requires ACCOUNTADMIN or MONITOR SECURITY)
        cur = conn.cursor()
        try:
            _read_only_execute(cur, "SELECT SYSTEM$GET_CMK_INFO()")
            r = cur.fetchone()
            message = str(r[0]) if r and r[0] is not None else ""
            state, summary = assess_cmk_message(message)
            evidence = EvidenceStatus.OBSERVED
            rstatus, detail = ResourceStatus.INSPECTED, None
        except Exception as exc:  # noqa: BLE001
            ctx.error("SYSTEM$GET_CMK_INFO", exc)
            state, summary = "unknown", "CMK status not accessible (requires ACCOUNTADMIN or MONITOR SECURITY)."
            evidence = EvidenceStatus.UNAVAILABLE
            rstatus, detail = ResourceStatus.INACCESSIBLE, f"CMK status not readable ({classify_error(exc)})"
        finally:
            cur.close()
        ctx.add_asset(NormalizedAsset(
            asset_type=AssetType.ENCRYPTION_CONFIGURATION, asset_name="Tri-Secret Secure (customer-managed key)",
            identity=f"snowflake|{account}|tri-secret-secure", cryptographic_purpose=CryptoPurpose.KEY_WRAPPING,
            provider=Provider.SNOWFLAKE, affected_layer=Layer.SNOWFLAKE, location=base,
            encryption_configuration=EncryptionConfiguration(
                enabled=True if state == "enabled" else False if state == "not_configured" else None,
                scope="composite-master-key", key_management="customer_managed" if state == "enabled"
                else "provider_managed" if state == "not_configured" else "unknown",
                details={"tri_secret_secure": state}),
            source_collector=self.collector_name, evidence_status=evidence,
            evidence_source="SELECT SYSTEM$GET_CMK_INFO() (raw output not retained)", collection_time=now,
            observed_values={"tri_secret_secure": state, "summary": summary},
            attributes={"optional_feature": True, "tri_secret_state": state}))
        ctx.resource("cmk_status", f"snowflake://{account}/cmk", status=rstatus, detail=detail, location=base)

        # ---- stages (inventory; encryption of internal stages is documented behaviour)
        cur = conn.cursor()
        try:
            _read_only_execute(cur, "SHOW STAGES IN ACCOUNT")
            for row in _rows(cur):
                self._stage_asset(ctx, base, row, now)
            ctx.resource("stages", f"snowflake://{account}/stages", location=base)
        except Exception as exc:  # noqa: BLE001
            ctx.error("SHOW STAGES IN ACCOUNT", exc)
            ctx.resource("stages", f"snowflake://{account}/stages", status=ResourceStatus.INACCESSIBLE,
                         detail=f"Stage inventory not readable ({classify_error(exc)})", location=base)
        finally:
            cur.close()

        if "login_history" in (self.settings.get("threat_sources") or []):
            self._login_history(ctx, conn, account)

        ctx.limitation("Snowflake: table data, UDF/procedure source, client drivers and negotiated TLS cipher "
                       "suites are not inspected. Default AES-256 encryption and TLS 1.2+ are recorded as "
                       "provider-documented behaviour, not live per-object observation.")
        ctx.limitation("Snowflake: external-stage cloud storage encryption (S3/Azure Blob/GCS SSE) is not "
                       "inspected by this collector.")

    def _login_history(self, ctx: CollectionContext, conn: Any, account: str | None) -> None:
        from app.scanners.threat_common import ThreatWindow, record_failure, record_ok, text, to_dt
        from app.schemas.security import SecurityEvent, event_id_for
        win = ThreatWindow(self.settings)
        src = "snowflake.login_history"
        sql = ("SELECT USER_NAME, CLIENT_IP, ERROR_CODE, COUNT(*) AS EVENTS, MIN(EVENT_TIMESTAMP) AS FIRST_SEEN, "
               "MAX(EVENT_TIMESTAMP) AS LAST_SEEN FROM SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY WHERE "
               f"EVENT_TIMESTAMP >= DATEADD('hour', -{int(win.hours)}, CURRENT_TIMESTAMP()) AND IS_SUCCESS = 'NO' "
               f"GROUP BY USER_NAME, CLIENT_IP, ERROR_CODE ORDER BY EVENTS DESC LIMIT {int(win.max_events) + 1}")
        cur = conn.cursor()
        try:
            _read_only_execute(cur, sql)
            rows = _rows(cur)
        except Exception as exc:  # noqa: BLE001
            record_failure(ctx, "snowflake", src, account, win, "LOGIN_HISTORY", exc)
            return
        finally:
            cur.close()
        count = 0
        for r in rows[:win.max_events]:
            native = f"{r.get('user_name')}|{r.get('client_ip')}|{r.get('error_code')}|{r.get('last_seen')}"
            count += ctx.add_event(SecurityEvent(
                event_id=event_id_for("snowflake", src, native), provider="snowflake", source=src, native_id=native,
                kind="signin", event_time=to_dt(r.get("last_seen")), event_type="Login", title="Login",
                actor=text(r.get("user_name")), source_ip=text(r.get("client_ip")), operation="Login",
                outcome="failure", error_code=text(r.get("error_code")),
                resource_id=f"snowflake://{account}", resource_type="SnowflakeAccount",
                scope={"account": account},
                attributes={"count": int(r.get("events") or 1), "first_seen": to_dt(r.get("first_seen"))}))
        record_ok(ctx, "snowflake", src, account, win, count, len(rows) > win.max_events)
        ctx.limitation("Snowflake: ACCOUNT_USAGE.LOGIN_HISTORY has up to 2 hours of latency; only failed logins "
                       "are collected.")

    def _parameter_asset(self, ctx: CollectionContext, base: AssetLocation, key: str, row: dict, now) -> None:
        value = "" if row.get("value") is None else str(row.get("value")).strip()
        loc = base.model_copy(update={"account_parameter": key})
        observed = {"parameter": key, "value": value, "default": row.get("default"), "level": row.get("level")}
        if key == "CLIENT_ENCRYPTION_KEY_SIZE":
            bits = int(value) if value.isdigit() else None
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.ENCRYPTION_CONFIGURATION, asset_name="Client-side staged-file encryption key size",
                identity=f"snowflake|{base.account}|param|{key}", algorithm=f"AES-{bits}" if bits in (128, 192, 256)
                else None, algorithm_family="AES" if bits else None, key_size=bits,
                cryptographic_purpose=CryptoPurpose.ENCRYPTION, provider=Provider.SNOWFLAKE,
                affected_layer=Layer.SNOWFLAKE, location=loc,
                encryption_configuration=EncryptionConfiguration(enabled=True, scope="client-side staged files",
                                                                 details={"key_size": bits}),
                source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
                evidence_source="SHOW PARAMETERS IN ACCOUNT", collection_time=now, observed_values=observed))
        elif key == "PERIODIC_DATA_REKEYING":
            enabled = value.lower() in ("true", "1", "yes")
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.ENCRYPTION_CONFIGURATION, asset_name="Periodic data rekeying",
                identity=f"snowflake|{base.account}|param|{key}", cryptographic_purpose=CryptoPurpose.DATA_AT_REST,
                provider=Provider.SNOWFLAKE, affected_layer=Layer.SNOWFLAKE, location=loc,
                rotation_policy=RotationPolicy(status="enabled" if enabled else "disabled",
                                               rotation_interval_days=365 if enabled else None,
                                               source="PERIODIC_DATA_REKEYING (data re-encrypted after keys "
                                                      "retire for one year)"),
                encryption_configuration=EncryptionConfiguration(enabled=True, scope="data-at-rest",
                                                                 details={"periodic_data_rekeying": enabled}),
                source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
                evidence_source="SHOW PARAMETERS IN ACCOUNT", collection_time=now, observed_values=observed,
                attributes={"optional_feature": True}))
        ctx.resource("account_parameter", f"snowflake://{base.account}/parameters/{key}", name=key, location=loc)

    def _stage_asset(self, ctx: CollectionContext, base: AssetLocation, row: dict, now) -> None:
        stype = str(row.get("type") or "").upper()
        name, db, schema = row.get("name"), row.get("database_name"), row.get("schema_name")
        loc = base.model_copy(update={"database": db, "schema": schema, "resource": f"{db}.{schema}.{name}",
                                      "resource_name": name})
        internal = stype.startswith("INTERNAL")
        has_key = str(row.get("has_encryption_key") or "").upper() in ("Y", "TRUE")
        ctx.add_asset(NormalizedAsset(
            asset_type=AssetType.ENCRYPTION_CONFIGURATION, asset_name=f"Stage {db}.{schema}.{name}",
            identity=f"snowflake|{base.account}|stage|{db}.{schema}.{name}",
            algorithm="AES-256" if internal else None, algorithm_family="AES" if internal else None,
            key_size=256 if internal else None, cryptographic_purpose=CryptoPurpose.DATA_AT_REST,
            provider=Provider.SNOWFLAKE, affected_layer=Layer.SNOWFLAKE, location=loc,
            encryption_configuration=EncryptionConfiguration(
                enabled=True if internal else None, scope="stage files",
                key_management="provider_managed" if internal else "unknown",
                details={"stage_type": stype, "has_encryption_key": has_key, "cloud": row.get("cloud")}),
            source_collector=self.collector_name,
            evidence_status=EvidenceStatus.PROVIDER_DOCUMENTED if internal else EvidenceStatus.OBSERVED,
            evidence_source="SHOW STAGES IN ACCOUNT" + ("; internal-stage AES-256 per Snowflake documentation"
                                                        if internal else ""),
            collection_time=now, observed_values={"type": stype, "has_encryption_key": has_key},
            attributes={"stage_type": "internal" if internal else "external"}))
        ctx.resource("stage", f"snowflake://{base.account}/{db}.{schema}.{name}", name=name, location=loc,
                     status=ResourceStatus.INSPECTED if internal else ResourceStatus.PARTIAL,
                     detail=None if internal else "External stage storage encryption not inspected")
