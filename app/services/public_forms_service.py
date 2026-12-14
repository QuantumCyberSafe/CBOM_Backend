"""Public website forms: contact enquiries (stored, then delivered by e-mail via Resend) and customer feedback
(stored for moderation as ``pending_review``). Never logs the submitter's message, the API key or the provider
response body."""
from __future__ import annotations

import hashlib
import hmac
import logging
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import ServiceUnavailableError
from app.models.feedback import ContactEnquiry, CustomerFeedback

log = logging.getLogger(__name__)
RESEND_API_URL = "https://api.resend.com/emails"
CONTACT_OK = "Your enquiry has been submitted successfully."
CONTACT_FAILED = "We could not submit your enquiry. Please try again later."


def _post(url: str, headers: dict[str, str], payload: dict[str, Any]) -> httpx.Response:
    with httpx.Client(timeout=15.0) as c:
        return c.post(url, headers=headers, json=payload)


def send_enquiry(full_name: str, work_email: str, inquiry_type: str, message: str) -> str | None:
    s = get_settings()
    if not (s.resend_api_key and s.resend_api_key.get_secret_value() and s.contact_from_email
            and s.contact_to_email):
        log.warning("contact enquiry rejected: e-mail delivery is not configured")
        raise ServiceUnavailableError(CONTACT_FAILED)
    payload = {
        "from": s.contact_from_email, "to": [s.contact_to_email], "reply_to": work_email,
        "subject": f"New website enquiry: {inquiry_type}",
        "text": ("New QuantumCyberSafe enquiry\n\n"
                 f"Name: {full_name}\nEmail: {work_email}\nInquiry type: {inquiry_type}\n\nMessage:\n{message}"),
    }
    try:
        r = _post(RESEND_API_URL, {"Authorization": f"Bearer {s.resend_api_key.get_secret_value()}",
                                   "Content-Type": "application/json"}, payload)
    except httpx.HTTPError as exc:
        log.warning("contact enquiry delivery failed: %s", type(exc).__name__)
        raise ServiceUnavailableError(CONTACT_FAILED) from None
    if r.is_error:
        log.warning("contact enquiry rejected by e-mail provider: HTTP %s", r.status_code)
        raise ServiceUnavailableError(CONTACT_FAILED)
    try:
        return (r.json() or {}).get("id")
    except ValueError:
        return None


def ip_hash(ip: str | None) -> str | None:
    if not ip:
        return None
    key = get_settings().jwt_secret_key.get_secret_value().encode()
    return hmac.new(key, f"feedback-ip:{ip}".encode(), hashlib.sha256).hexdigest()


def create_feedback(db: Session, data: dict[str, Any], ip: str | None) -> CustomerFeedback:
    fb = CustomerFeedback(**data, status="pending_review", verified=False, helpful_count=0,
                          submitter_ip_hash=ip_hash(ip))
    db.add(fb)
    db.commit()
    db.refresh(fb)
    return fb


def submit_enquiry(db: Session, data: dict[str, str], ip: str | None) -> str | None:
    """Store the enquiry, then deliver it. The stored row records the outcome (delivered / delivery_failed);
    a delivery failure still answers 503 so the visitor knows the team was not notified."""
    enq = ContactEnquiry(**data, delivery_status="received", submitter_ip_hash=ip_hash(ip))
    db.add(enq)
    db.commit()
    try:
        email_id = send_enquiry(data["full_name"], data["work_email"], data["inquiry_type"], data["message"])
    except ServiceUnavailableError:
        enq.delivery_status = "delivery_failed"
        db.commit()
        raise
    enq.delivery_status, enq.email_id, enq.delivered_at = "delivered", email_id, datetime.now(timezone.utc)
    db.commit()
    return email_id
