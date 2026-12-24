from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from klarpay_shield.core.models import (
    NormalizedDisputeEvent,
    ShopifyOrderEvidence,
    TriageDecisionResult,
    TriageOutcome,
)


def evaluate_dispute_triage(
    dispute: NormalizedDisputeEvent,
    evidence: ShopifyOrderEvidence,
    auto_accept_loss_minor: int = 2500,
    now: Optional[datetime] = None,
) -> TriageDecisionResult:
    """
    Deterministic 85%-rule engine executed BEFORE any LLM call or external submission.
    Protects merchants from burning their single irreversible Klarna V4 representment shot.
    """
    ref_now = now or datetime.now(timezone.utc)
    hours_left = dispute.hours_until_deadline(ref_now)
    sla_priority = 0 if hours_left <= 96 else (1 if hours_left <= 168 else 2)
    reasons: list[str] = []

    # 1. Low-value threshold auto-deflect check (avoids escalated arbitration/dispute operational waste)
    if dispute.amount_minor <= auto_accept_loss_minor:
        reasons.append(
            f"Disputed amount ({dispute.amount_minor} minor units) <= merchant auto-accept threshold ({auto_accept_loss_minor})."
        )
        return TriageDecisionResult(
            outcome=TriageOutcome.RED_AUTO_ACCEPT_LOSS,
            confidence_score=98,
            rationale=reasons,
            sla_priority=sla_priority,
        )

    # 2. Already refunded in full -> auto-submit refund proof immediately
    if evidence.refunded_amount_minor >= dispute.amount_minor:
        reasons.append("Full refund already recorded in Shopify ledger; submitting verified credit proof.")
        return TriageDecisionResult(
            outcome=TriageOutcome.GREEN_AUTO_SUBMIT,
            confidence_score=99,
            rationale=reasons,
            sla_priority=sla_priority,
        )

    # 3. Missing shipment / unfulfilled order check
    if evidence.tracking is None:
        if hours_left <= 36:
            reasons.append("No carrier fulfillment record exists and <36h remain before SLA expiry; accepting loss safely.")
            return TriageDecisionResult(
                outcome=TriageOutcome.RED_AUTO_ACCEPT_LOSS,
                confidence_score=92,
                rationale=reasons,
                sla_priority=0,
            )
        reasons.append("No fulfillment tracking attached to order; holding for merchant review.")
        return TriageDecisionResult(
            outcome=TriageOutcome.MANUAL_REVIEW,
            confidence_score=40,
            rationale=reasons,
            sla_priority=sla_priority,
        )

    tracking = evidence.tracking

    # 4. In-transit parcel logic (Yellow Hold unless deadline is imminent <24h)
    if tracking.delivery_status in ("IN_TRANSIT", "OUT_FOR_DELIVERY", "PENDING"):
        if hours_left > 24.0:
            reasons.append(
                f"Parcel {tracking.tracking_number} is {tracking.delivery_status} with {hours_left:.1f}h remaining; scheduling T-24h re-check."
            )
            return TriageDecisionResult(
                outcome=TriageOutcome.YELLOW_HOLD_TRANSIT,
                confidence_score=78,
                rationale=reasons,
                sla_priority=sla_priority,
            )
        reasons.append("Deadline <24h while parcel in transit; escalating to manual review before irreversible submit.")
        return TriageDecisionResult(
            outcome=TriageOutcome.MANUAL_REVIEW,
            confidence_score=52,
            rationale=reasons,
            sla_priority=0,
        )

    # 5. Confirmed carrier delivery + postal code verification
    postal_clean_order = evidence.shipping_postal_code.replace(" ", "").upper()[:5]
    postal_clean_track = tracking.destination_postal_code.replace(" ", "").upper()[:5]
    postal_match = postal_clean_order == postal_clean_track

    if tracking.delivery_status == "DELIVERED" and postal_match:
        score = 88
        reasons.append(
            f"Confirmed {tracking.carrier_name} delivery ({tracking.tracking_number}) matching destination postal code {evidence.shipping_postal_code}."
        )
        if evidence.billing_postal_match:
            score += 5
            reasons.append("Billing and shipping postal codes match + AVS/3DS verified.")
        if evidence.prior_completed_orders_count > 0:
            score += 4
            reasons.append(f"Customer account has {evidence.prior_completed_orders_count} prior undisputed orders.")
        if tracking.signed_by:
            score += 3
            reasons.append(f"Proof of delivery signed by '{tracking.signed_by}'.")
        return TriageDecisionResult(
            outcome=TriageOutcome.GREEN_AUTO_SUBMIT,
            confidence_score=min(score, 100),
            rationale=reasons,
            sla_priority=sla_priority,
        )

    reasons.append("Delivery status exception or postal mismatch detected; routing to manual verification.")
    return TriageDecisionResult(
        outcome=TriageOutcome.MANUAL_REVIEW,
        confidence_score=45,
        rationale=reasons,
        sla_priority=sla_priority,
    )
