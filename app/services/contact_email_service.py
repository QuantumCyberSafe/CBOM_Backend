
import os
import logging
import httpx

logger = logging.getLogger(__name__)

RESEND_API_URL = "https://api.resend.com/emails"

async def send_contact_enquiry(
    full_name: str,
    visitor_email: str,
    inquiry_type: str,
    message: str,
):
    api_key = os.getenv("RESEND_API_KEY")
    from_email = os.getenv("CONTACT_FROM_EMAIL")
    to_email = os.getenv("CONTACT_TO_EMAIL")

    if not all([api_key, from_email, to_email]):
        raise RuntimeError("Contact email service is not configured")

    payload = {
        "from": from_email,
        "to": [to_email],
        "reply_to": visitor_email,
        "subject": f"New website enquiry: {inquiry_type}",
        "text": (
            "New QuantumCyberSafe enquiry\n\n"
            f"Name: {full_name}\n"
            f"Email: {visitor_email}\n"
            f"Inquiry type: {inquiry_type}\n\n"
            f"Message:\n{message}"
        ),
    }

    async with httpx.AsyncClient(timeout=15.0) as client:
        response = await client.post(
            RESEND_API_URL,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json=payload,
        )

        if response.is_error:
            logger.error(
                "Resend rejected email: HTTP %s | Response: %s",
                response.status_code,
                response.text,
            )
            response.raise_for_status()

        return response.json()