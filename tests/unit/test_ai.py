"""AI layer: sanitisation, Groq client resilience (mock transport — no network), response validation."""
from __future__ import annotations

import json

import httpx
import pytest
from pydantic import SecretStr

from app.ai.groq_client import AIUnavailable, GroqClient
from app.ai.response_validator import validate_ai_response
from app.ai.sanitizer import sanitize_finding, scrub
from app.core.config import Settings


def finding(**kw):
    f = {"finding_id": "CBOM-ABC123", "finding_name": "Weak RSA Key Size", "category": "Cryptographic Weakness",
         "attack_name": "RSA factoring attack", "threat_scenario": "t", "severity": "high", "status": "confirmed_weakness",
         "affected_layer": "cloud", "provider": "aws",
         "description": "Key arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab on "
                        "host db01.corp.example.com 10.1.2.3 password=hunter2 AKIAABCDEFGHIJKLMNOP",
         "security_impact": "i", "recommendation": "r", "cwe": ["CWE-326"],
         "location": {"account": "111122223333", "host": "db01.corp.example.com", "file_path": "/srv/app/secret.py"},
         "affected_asset": {"asset_id": "ast-1", "asset_name": "prod-payments-key", "asset_type": "key",
                            "algorithm": "RSA-1024", "key_size": 1024, "cryptographic_purpose": "signature"},
         "evidence": {"confidence": "high", "observed_value": {"versions": ["TLS1.0"], "snippet": "token=abc",
                                                               "hosts": ["a.example.com"]},
                      "expected_value": "TLS1.2", "source": "kms:DescribeKey", "related_resource": "arn:aws:kms:..."}}
    f.update(kw)
    return f


def test_sanitizer_removes_identifiers_and_secrets():
    s = sanitize_finding(finding())
    blob = json.dumps(s)
    for leaked in ("111122223333", "db01.corp.example.com", "10.1.2.3", "hunter2", "AKIAABCDEFGHIJKLMNOP",
                   "prod-payments-key", "/srv/app", "token=abc", "a.example.com", "location", "related_resource"):
        assert leaked not in blob, leaked
    assert s["asset"]["algorithm"] == "RSA-1024" and s["evidence"]["observed_value"] == {"versions": ["TLS1.0"]}


def test_scrub_paths_and_urls():
    assert "[url]" in scrub("see https://internal.example/x") and "C:\\" not in scrub("C:\\Users\\bob\\key.pem")


def _settings(**kw):
    return Settings(groq_api_key=SecretStr("gsk_test_not_real"), groq_max_retries=2, groq_timeout_seconds=1, **kw)


def _ok(content):
    return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(content)}}]})


def test_client_success_and_auth_header_never_logged(caplog):
    seen = {}

    def handler(req):
        seen["auth"] = req.headers["authorization"]
        seen["body"] = json.loads(req.content)
        return _ok({"recommendations": []})
    c = GroqClient(_settings(), transport=httpx.MockTransport(handler), sleep=lambda s: None)
    assert c.chat_json("sys", "user") == {"recommendations": []}
    assert seen["auth"] == "Bearer gsk_test_not_real" and seen["body"]["response_format"] == {"type": "json_object"}
    assert "gsk_test_not_real" not in caplog.text


def test_client_retries_429_with_retry_after_then_succeeds():
    calls, sleeps = [], []

    def handler(req):
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(429, headers={"retry-after": "3"})
        return _ok({"recommendations": []})
    c = GroqClient(_settings(), transport=httpx.MockTransport(handler), sleep=sleeps.append)
    c.chat_json("s", "u")
    assert len(calls) == 2 and sleeps == [3.0]


def test_client_timeout_exhausts_retries():
    def handler(req):
        raise httpx.ReadTimeout("slow")
    c = GroqClient(_settings(), transport=httpx.MockTransport(handler), sleep=lambda s: None)
    with pytest.raises(AIUnavailable, match="timeout"):
        c.chat_json("s", "u")


def test_client_non_retryable_and_malformed():
    c = GroqClient(_settings(), transport=httpx.MockTransport(lambda r: httpx.Response(401)), sleep=lambda s: None)
    with pytest.raises(AIUnavailable, match="401"):
        c.chat_json("s", "u")
    bad = httpx.MockTransport(lambda r: httpx.Response(200, json={"choices": [{"message": {"content": "not json"}}]}))
    with pytest.raises(AIUnavailable, match="malformed"):
        GroqClient(_settings(), transport=bad, sleep=lambda s: None).chat_json("s", "u")


def test_client_requires_key():
    with pytest.raises(AIUnavailable):
        GroqClient(Settings(groq_api_key=None))


GOOD = {"finding_id": "CBOM-ABC123", "explanation": "The RSA key is too short for current guidance.",
        "threat_analysis": "Factoring could recover the key.", "security_impact": "Signature forgery.",
        "recommendations": [{"priority": "high", "action": "Rotate to RSA-3072", "technical_guidance": "...",
                             "validation_steps": ["rescan"]}],
        "references": [{"title": "NIST SP 800-131A", "url": "https://csrc.nist.gov/x"},
                       {"title": "bad", "url": "javascript:alert(1)"}],
        "severity": "low"}


def test_validator_accepts_good_drops_severity_and_bad_urls():
    out, problems = validate_ai_response({"recommendations": [GOOD]}, {"CBOM-ABC123"})
    item = out["CBOM-ABC123"]
    assert "severity" not in item.model_dump()
    assert item.references[1].url is None and not problems


def test_validator_rejects_invented_finding_and_attack_claims():
    invented = dict(GOOD, finding_id="CBOM-INVENTED")
    claim = dict(GOOD, explanation="This server was compromised by attackers last week.")
    out, problems = validate_ai_response({"recommendations": [invented, claim]}, {"CBOM-ABC123"})
    assert out == {} and len(problems) == 2


def test_validator_rejects_schema_violations():
    out, problems = validate_ai_response({"recommendations": [{"finding_id": "CBOM-ABC123"}]}, {"CBOM-ABC123"})
    assert out == {} and problems
