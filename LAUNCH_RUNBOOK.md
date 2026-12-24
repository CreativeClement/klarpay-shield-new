# KLARPAY SHIELD // Production Launch & Autonomous Growth Runbook

## 1. Architecture Summary
KlarPay Shield is an autonomous Shopify micro-SaaS built for **Klarna Disputes Flow 2026 (Disputes API V4)** and **PayPal Customer Disputes API v1**:
- **85% Deterministic Pipeline:** Constant-time HMAC verification (`Klarna-Signature`, `X-Shopify-Hmac-Sha256`), replay-safe idempotency table, least-privilege Shopify GraphQL evidence harvesting (`read_orders, read_fulfillments, read_customers`), and Green/Yellow/Red readiness triage.
- **15% Bounded Synthesis + Hard Fact Verifier:** Any optional LLM prose is strictly checked against ground-truth order numbers, tracking numbers, decimal currency figures, and ISO dates. Any discrepancy automatically strips the prose and falls back to the deterministic Jinja2 legal template.
- **7 MB PDF Compliance Engine:** Compiles single-file `%PDF-` dossiers with embedded SHA-256 chain-of-custody hashes and enforces Klarna V4's 7,000,000-byte ceiling prior to calling `POST /v4/payment/disputes/{id}/attachments` -> `POST /v4/payment/disputes/{id}/respond`.

## 2. Local Verification & Test Suite
```bash
python -m unittest discover -s tests -v
python -m klarpay_shield.api.server
```
Open `http://localhost:8080/console` to inspect the embedded merchant command center and 25%-vs-flat-$149 ROI calculator.

## 3. Deploy to Render / Railway / Fly.io (10 Minutes)
1. Push this repository to GitHub (`CreativeClement/klarpay-shield`).
2. Create a new Docker Web Service on Render or Railway with a persistent volume (or connect your Supabase Postgres URL).
3. Set `KLARPAY_MASTER_KEY`, `SHOPIFY_API_KEY`, and `SHOPIFY_API_SECRET`.
4. In Shopify Partners Dashboard:
   - Import `shopify.app.toml`
   - Enable **Shopify Managed Pricing / Billing API** tiers: Starter ($79/mo, 7-day trial), Growth ($149/mo, 7-day trial), Scale ($299/mo, 7-day trial) — **0% Shopify revenue share on your first $1,000,000 gross revenue**.
5. Turn on **Shopify App Store Search Ads** ($20/day initial validation cap) targeting: `klarna disputes`, `paypal disputes`, `chargeflow alternative`, `chargeback automation`.
