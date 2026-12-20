
import logging

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, EmailStr, Field

from app.service.contact_email_service import send_contact_enquiry

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/contact", tags=["Contact"])


class ContactEnquiryRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    work_email: EmailStr
    inquiry_type: str = Field(min_length=2, max_length=100)
    message: str = Field(min_length=10, max_length=5000)


@router.post("/enquiries")
async def create_contact_enquiry(data: ContactEnquiryRequest):
    try:
        result = await send_contact_enquiry(
            full_name=data.full_name,
            visitor_email=str(data.work_email),
            inquiry_type=data.inquiry_type,
            message=data.message,
        )

        return {
            "success": True,
            "message": "Your enquiry has been submitted successfully.",
            "email_id": result.get("id"),
        }

    except Exception:
        logger.exception("Contact enquiry email delivery failed")

        raise HTTPException(
            status_code=503,
            detail="We could not submit your enquiry. Please try again later.",
        )
