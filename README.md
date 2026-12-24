# KlarPay Shield v2 — Autonomous Klarna Flow 2026 (V4) & PayPal Representment Engine

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy)

Self-serve Shopify micro-SaaS built for **Klarna Disputes Flow 2026 (Disputes API V4)** and **PayPal Customer Disputes API v1**, ready for the **Shopify Jan 1, 2027 Expiring Offline Token** standard.

## Included in v2
- **Complete Shopify OAuth 2.0 + Expiring Offline Token Rotation (`expiring=1`)** (`/auth/shopify/install`, `/auth/shopify/callback`)
- **Zero-Cookie Embedded Shopify App Bridge JWT Session Auth** (`POST /api/v1/merchant/settings`)
- **Mandatory GDPR & Lifecycle Webhooks** (`/webhooks/shopify/gdpr`, `/webhooks/shopify/uninstalled`) + Hosted `/privacy` & `/terms`
- **Deterministic Readiness Triage + Anti-Hallucination Fact Verifier + <=7.0 MB `%PDF-` Dossier Compiler**
- **1-Click Render Blueprint (`render.yaml` + `Dockerfile`)** with persistent WAL disk & auto-generated AES/HMAC master key
- **2026 Compliant Shopify App Store Submission Kit & Media Assets** (`SHOPIFY_APP_STORE_SUBMISSION_KIT.md` + `store_assets/`)

## Local Verification
```bash
python -m unittest discover -s tests -v
python -m klarpay_shield.api.server
```
