from __future__ import annotations

import re
from typing import Callable, Optional

from jinja2 import Template

from klarpay_shield.core.models import NormalizedDisputeEvent, ShopifyOrderEvidence

DETERMINISTIC_JINJA_TEMPLATE = Template(
    """FORMAL REPRESENTMENT SUBMISSION — {{ provider }} DISPUTE {{ dispute_id }}
Framework: {{ framework }} | Reason Code: {{ reason_code }} | Disputed Amount: {{ amount_formatted }} {{ currency }}

1. TRANSACTION & AUTHORIZATION VERIFICATION
Order {{ order_name }} (Capture/Transaction Reference: {{ capture_id }}) was authorized on {{ order_created_at }} for {{ total_formatted }} {{ currency }} from client IP {{ client_ip }} ({{ avs_result }}). Billing-to-shipping postal verification matched: {{ billing_match }}. Prior undisputed orders on customer profile: {{ prior_orders }}.

2. CARRIER FULFILLMENT & DELIVERY PROOF
{% if tracking %}Fulfilled via {{ tracking.carrier_name }} under tracking number {{ tracking.tracking_number }}. Carrier scan confirmed {{ tracking.delivery_status }} on {{ tracking.delivered_at or 'recorded delivery timestamp' }} to {{ shipping_city }}, {{ shipping_postal_code }}, {{ shipping_country }} (Recipient: {{ recipient_name }}{% if tracking.signed_by %}, Signed: {{ tracking.signed_by }}{% endif %}).{% else %}Order ledger shows recorded refund of {{ refunded_formatted }} {{ currency }} credited against original capture {{ capture_id }}.{% endif %}

3. POLICY & CONCLUSION
Merchant fulfilled all contractual obligations and attached primary PDF invoice, carrier delivery scan proof, and customer communication logs. We respectfully request full reversal of this dispute in the merchant's favor."""
)


def format_minor_amount(amount_minor: int) -> str:
    return f"{amount_minor / 100.0:.2f}"


def render_deterministic_rebuttal(
    dispute: NormalizedDisputeEvent, evidence: ShopifyOrderEvidence
) -> str:
    return DETERMINISTIC_JINJA_TEMPLATE.render(
        provider=dispute.provider.value,
        dispute_id=dispute.external_dispute_id,
        framework=dispute.framework,
        reason_code=dispute.reason_code,
        amount_formatted=format_minor_amount(dispute.amount_minor),
        currency=dispute.currency,
        order_name=evidence.order_name,
        capture_id=evidence.capture_or_txn_id,
        order_created_at=evidence.created_at,
        total_formatted=format_minor_amount(evidence.total_amount_minor),
        refunded_formatted=format_minor_amount(evidence.refunded_amount_minor),
        client_ip=evidence.client_ip,
        avs_result=evidence.avs_cvv_result,
        billing_match="YES" if evidence.billing_postal_match else "NO",
        prior_orders=evidence.prior_completed_orders_count,
        tracking=evidence.tracking,
        shipping_city=evidence.shipping_city,
        shipping_postal_code=evidence.shipping_postal_code,
        shipping_country=evidence.shipping_country,
        recipient_name=evidence.recipient_name,
    ).strip()


def verify_llm_rebuttal_facts(
    candidate_text: str,
    dispute: NormalizedDisputeEvent,
    evidence: ShopifyOrderEvidence,
) -> tuple[bool, list[str]]:
    """
    Hard Deterministic Anti-Hallucination Gate:
      1. Must contain exact Shopify order_name and capture_or_txn_id.
      2. If tracking exists, must contain exact tracking_number.
      3. Every decimal currency amount (e.g. 189.00) appearing in candidate_text MUST exist in approved ground-truth amounts.
      4. Every ISO-like YYYY-MM-DD date appearing in candidate_text MUST exist in ground-truth timestamps.
      5. Length must be between 120 and 2400 characters.
    """
    violations: list[str] = []
    text = (candidate_text or "").strip()
    if not (120 <= len(text) <= 2400):
        violations.append(f"Length {len(text)} outside safe [120, 2400] bounds.")

    if evidence.order_name not in text:
        violations.append(f"Missing exact order_name '{evidence.order_name}'.")
    if evidence.capture_or_txn_id not in text:
        violations.append(f"Missing exact capture_or_txn_id '{evidence.capture_or_txn_id}'.")

    if evidence.tracking and evidence.tracking.tracking_number not in text:
        violations.append(f"Missing exact tracking_number '{evidence.tracking.tracking_number}'.")

    # Verify all decimal money figures (e.g. $149.50 or 149.50 USD) match known ground truth
    allowed_decimals = {
        format_minor_amount(dispute.amount_minor),
        format_minor_amount(evidence.total_amount_minor),
        format_minor_amount(evidence.refunded_amount_minor),
    }
    if dispute.partner_proposed_refund_minor:
        allowed_decimals.add(format_minor_amount(dispute.partner_proposed_refund_minor))

    found_decimals = set(re.findall(r"(?<![\d.])\d+\.\d{2}(?![\d.])", text))
    # Exclude IPv4 substrings by removing client_ip before decimal check
    text_no_ip = text.replace(evidence.client_ip, "")
    found_decimals = set(re.findall(r"(?<![\d.])\d+\.\d{2}(?![\d.])", text_no_ip))
    unverified_amounts = found_decimals - allowed_decimals
    if unverified_amounts:
        violations.append(f"Hallucinated/unverified currency figure(s) detected: {sorted(unverified_amounts)}")

    # Verify any YYYY-MM-DD dates match order created_at, shipped_at, delivered_at, or deadline_iso
    allowed_dates = {
        evidence.created_at[:10],
        dispute.deadline_iso[:10],
    }
    if evidence.tracking:
        if evidence.tracking.shipped_at:
            allowed_dates.add(evidence.tracking.shipped_at[:10])
        if evidence.tracking.delivered_at:
            allowed_dates.add(evidence.tracking.delivered_at[:10])

    found_dates = set(re.findall(r"\b\d{4}-\d{2}-\d{2}\b", text))
    unverified_dates = found_dates - allowed_dates
    if unverified_dates:
        violations.append(f"Hallucinated/unverified ISO date(s) detected: {sorted(unverified_dates)}")

    return (len(violations) == 0), violations


LLMCallable = Callable[[NormalizedDisputeEvent, ShopifyOrderEvidence], str]


def synthesize_verified_rebuttal(
    dispute: NormalizedDisputeEvent,
    evidence: ShopifyOrderEvidence,
    llm_generator: Optional[LLMCallable] = None,
) -> tuple[str, str, list[str]]:
    """
    Executes bounded LLM generation (if configured) and runs the hard deterministic verifier.
    Automatically strips unverified prose and falls back to Jinja2 legal template on any violation.
    """
    if llm_generator is not None:
        try:
            draft = llm_generator(dispute, evidence)
            passed, violations = verify_llm_rebuttal_facts(draft, dispute, evidence)
            if passed:
                return draft.strip(), "VERIFIED_LLM", []
            return render_deterministic_rebuttal(dispute, evidence), "DETERMINISTIC_FALLBACK", violations
        except Exception as exc:
            return (
                render_deterministic_rebuttal(dispute, evidence),
                "DETERMINISTIC_FALLBACK",
                [f"LLM runtime exception fallback: {exc}"],
            )

    return render_deterministic_rebuttal(dispute, evidence), "DETERMINISTIC_FALLBACK", []
