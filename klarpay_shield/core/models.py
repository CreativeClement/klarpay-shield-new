from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field, field_validator


class DisputeProvider(str, Enum):
    KLARNA = "KLARNA"
    PAYPAL = "PAYPAL"


class DisputeState(str, Enum):
    INITIATED = "INITIATED"
    HOLD_IN_TRANSIT = "HOLD_IN_TRANSIT"
    READY = "READY"
    REPRESENTMENT = "REPRESENTMENT"
    ACCEPTED_LOSS = "ACCEPTED_LOSS"
    PRE_ARBITRATION = "PRE_ARBITRATION"
    ARBITRATION = "ARBITRATION"
    CLOSED_WON = "CLOSED_WON"
    CLOSED_LOST = "CLOSED_LOST"
    ERROR = "ERROR"


class TriageOutcome(str, Enum):
    GREEN_AUTO_SUBMIT = "GREEN_AUTO_SUBMIT"
    YELLOW_HOLD_TRANSIT = "YELLOW_HOLD_TRANSIT"
    RED_AUTO_ACCEPT_LOSS = "RED_AUTO_ACCEPT_LOSS"
    MANUAL_REVIEW = "MANUAL_REVIEW"


class CarrierTrackingProof(BaseModel):
    carrier_name: str = Field(..., min_length=2, max_length=64)
    tracking_number: str = Field(..., min_length=4, max_length=128)
    delivery_status: str = Field(..., pattern=r"^(DELIVERED|IN_TRANSIT|OUT_FOR_DELIVERY|PENDING|EXCEPTION)$")
    shipped_at: Optional[str] = None
    delivered_at: Optional[str] = None
    signed_by: Optional[str] = None
    destination_postal_code: str = Field(..., min_length=3, max_length=20)
    destination_city: str = Field(..., min_length=1, max_length=80)
    destination_country: str = Field(..., min_length=2, max_length=2)
    gps_or_scan_summary: str = Field(default="Carrier terminal delivery scan confirmed at recipient address.")


class ShopifyOrderEvidence(BaseModel):
    shopify_order_id: str
    order_name: str
    capture_or_txn_id: str
    created_at: str
    total_amount_minor: int = Field(..., gt=0)
    refunded_amount_minor: int = Field(default=0, ge=0)
    currency: str = Field(..., min_length=3, max_length=3)
    customer_email_masked: str
    recipient_name: str
    shipping_address_line: str
    shipping_city: str
    shipping_postal_code: str
    shipping_country: str = Field(..., min_length=2, max_length=2)
    billing_postal_match: bool = True
    avs_cvv_result: str = "AVS_MATCH_Y / 3DS_PASS"
    client_ip: str = "203.0.113.42"
    prior_completed_orders_count: int = Field(default=0, ge=0)
    line_items_summary: list[str] = Field(default_factory=list)
    customer_communication_log: list[str] = Field(default_factory=list)
    return_policy_excerpt: str = (
        "All returns require RMA authorization within 30 days of confirmed carrier delivery."
    )
    tracking: Optional[CarrierTrackingProof] = None

    @field_validator("currency")
    @classmethod
    def uppercase_currency(cls, value: str) -> str:
        return value.upper()


class NormalizedDisputeEvent(BaseModel):
    provider: DisputeProvider
    external_dispute_id: str = Field(..., min_length=4, max_length=255)
    capture_or_txn_id: str = Field(..., min_length=3, max_length=128)
    framework: str = Field(default="FRAMEWORK_2026")
    reason_code: str = Field(..., min_length=3, max_length=120)
    amount_minor: int = Field(..., gt=0)
    currency: str = Field(..., min_length=3, max_length=3)
    deadline_iso: str
    customer_claim_notes: str = Field(default="")
    partner_proposed_refund_minor: Optional[int] = None

    def hours_until_deadline(self, now: Optional[datetime] = None) -> float:
        ref = now or datetime.now(timezone.utc)
        dt = datetime.fromisoformat(self.deadline_iso.replace("Z", "+00:00"))
        return (dt - ref).total_seconds() / 3600.0


class TriageDecisionResult(BaseModel):
    outcome: TriageOutcome
    confidence_score: int = Field(..., ge=0, le=100)
    rationale: list[str]
    sla_priority: int = Field(..., ge=0, le=3)  # 0 = Urgent (<96h / 4-day fraud), 1 = <7d, 2 = standard 21d


class CompiledDossier(BaseModel):
    dispute_id: str
    filename: str
    pdf_bytes: bytes
    byte_length: int
    sha256_hex: str
    rebuttal_text: str
    rebuttal_source: str  # VERIFIED_LLM | DETERMINISTIC_FALLBACK
