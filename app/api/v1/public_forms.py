"""Public website forms (no sign-in): contact enquiries and customer feedback. Rate-limited per client IP."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Request, status
from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints

from app.api.deps import DB
from app.api.middleware import client_ip
from app.core.config import get_settings
from app.services import public_forms_service as svc
from app.services.dashboard_service import utc

router = APIRouter()
Text = Annotated[str, StringConstraints(strip_whitespace=True)]


class ContactEnquiryIn(BaseModel):
    full_name: Annotated[Text, Field(min_length=2, max_length=120)]
    work_email: EmailStr
    inquiry_type: Annotated[Text, Field(min_length=2, max_length=100)]
    message: Annotated[Text, Field(min_length=10, max_length=5000)]


class ContactEnquiryOut(BaseModel):
    success: bool
    message: str
    email_id: str | None = None


class FeedbackIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[Text, Field(min_length=2, max_length=120)]
    role: Annotated[Text, Field(max_length=120)] | None = None
    organisation: Annotated[Text, Field(max_length=160)] | None = None
    category: Annotated[Text, Field(min_length=2, max_length=80)]
    rating: int = Field(ge=1, le=5)
    comment: Annotated[Text, Field(min_length=10, max_length=2000)]


class FeedbackOut(BaseModel):
    id: str
    name: str
    role: str | None
    organisation: str | None
    category: str
    rating: int
    comment: str
    status: str
    verified: bool
    helpful_count: int
    created_at: datetime


@router.post("/contact/enquiries", tags=["contact"], response_model=ContactEnquiryOut,
             summary="Submit a website enquiry (public; stored and e-mailed to the QuantumCyberSafe team)")
def create_contact_enquiry(data: ContactEnquiryIn, request: Request, db: DB) -> ContactEnquiryOut:
    email_id = svc.submit_enquiry(db, {"full_name": data.full_name, "work_email": str(data.work_email),
                                       "inquiry_type": data.inquiry_type, "message": data.message},
                                  client_ip(request, get_settings()))
    return ContactEnquiryOut(success=True, message=svc.CONTACT_OK, email_id=email_id)


@router.post("/feedback", tags=["feedback"], response_model=FeedbackOut, status_code=status.HTTP_201_CREATED,
             summary="Submit customer feedback (public; held as pending_review until moderated)")
def create_feedback(data: FeedbackIn, request: Request, db: DB) -> FeedbackOut:
    fb = svc.create_feedback(db, {**data.model_dump(), "role": data.role or None,
                                  "organisation": data.organisation or None},
                             client_ip(request, get_settings()))
    return FeedbackOut(id=fb.id, name=fb.name, role=fb.role, organisation=fb.organisation, category=fb.category,
                       rating=fb.rating, comment=fb.comment, status=fb.status, verified=fb.verified,
                       helpful_count=fb.helpful_count, created_at=utc(fb.created_at))
