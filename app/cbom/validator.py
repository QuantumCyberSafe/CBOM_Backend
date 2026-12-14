"""CycloneDX 1.6 JSON schema validation (cyclonedx-python-lib strict JSON validator, offline schemas)."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


@dataclass
class CbomValidationResult:
    valid: bool
    validator: str
    errors: list[str] = field(default_factory=list)


def validate_cbom(doc: dict[str, Any] | str) -> CbomValidationResult:
    try:
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
    except ImportError:  # pragma: no cover
        return CbomValidationResult(False, "unavailable", ["cyclonedx-python-lib[json-validation] not installed"])
    text = doc if isinstance(doc, str) else json.dumps(doc)
    err = JsonStrictValidator(SchemaVersion.V1_6).validate_str(text)
    if err is None:
        return CbomValidationResult(True, "cyclonedx-python-lib JsonStrictValidator (CycloneDX 1.6)")
    detail = getattr(err, "data", None)
    msg = str(getattr(detail, "message", None) or err)
    path = "/".join(str(p) for p in getattr(detail, "absolute_path", []) or [])
    return CbomValidationResult(False, "cyclonedx-python-lib JsonStrictValidator (CycloneDX 1.6)",
                                [f"{path}: {msg}"[:2000] if path else msg[:2000]])
