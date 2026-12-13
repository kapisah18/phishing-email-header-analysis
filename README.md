# Phishing Email Investigation & SMTP Header Analysis

## 📌 Case Overview
- **Alert Source:** User Reported Phishing Mailbox (`finance.ops@corp-target.example.com`)
- **Sample Artifact:** [`suspicious_invoice.eml`](./suspicious_invoice.eml)
- **Classification:** **True Positive — Credential Harvesting & Brand Impersonation (MITRE ATT&CK T1566.001 / T1566.002)**
- **Severity:** High

---

## 🔍 1. SMTP Header Forensics
Inspecting the raw `.eml` headers bottom-to-top revealed multiple authentication and routing anomalies:

| Header Field | Observed Value | Security Finding |
| :--- | :--- | :--- |
| **From** | `"Microsoft 365 Billing Support" <billing@micros0ft-billing.example.com>` | **Typosquatting / Brand Spoofing:** Uses `0` instead of `o` (`micros0ft`) to impersonate Microsoft. |
| **Return-Path** | `<bounce-9482@mailer-dispatch.example.org>` | **Envelope Mismatch:** Bounce domain differs completely from the visible `From` domain. |
| **Reply-To** | `<support-desk@urgent-verify-portal.example.org>` | **Redirected Replies:** Replies route to a separate third-party infrastructure. |
| **Originating Received Hop** | `srv42.mailer-dispatch.example.org [203.0.113.45]` | **Unauthorized MTA:** External relay IP not associated with Microsoft 365 infrastructure. |
| **SPF** | `fail` | Sending IP `203.0.113.45` is not authorized in the domain's SPF record. |
| **DKIM** | `none` | Message lacks a cryptographic DKIM signature. |
| **DMARC** | `fail` (`header.from=micros0ft-billing.example.com`) | Alignment failed across both SPF and DKIM checks. |

---

## 🧪 2. Payload & Attachment Analysis
1. **Embedded URL:** `http://login-micros0ft-auth.example.org/owa/session-verify?id=88492`
   - Uses unencrypted HTTP and brand impersonation to mimic an Outlook Web Access (OWA) login page.
2. **HTML Attachment (`Invoice_INV-88492.html`):**
   - Decoding the Base64 MIME payload reveals an obfuscated HTML redirector (`window.location.href`) designed to bypass link-scanning gateways and forward victims directly to the credential harvesting page.

---

## 🛡️ 3. Extracted Indicators of Compromise (IoCs)

| Indicator Type | Value | Threat Intel Enrichment (Simulated Lab) |
| :--- | :--- | :--- |
| **Sender IP** | `203.0.113.45` | Flagged on VirusTotal / AbuseIPDB for bulk spam & phishing relays |
| **Spoofed Domain** | `micros0ft-billing.example.com` | Newly registered lookalike domain; flagged on URLhaus |
| **Phishing URL** | `http://login-micros0ft-auth.example.org/owa/session-verify?id=88492` | Classified as credential phishing |
| **Attachment Name** | `Invoice_INV-88492.html` | HTML smuggling / JavaScript redirector |

---

## 🚨 4. Containment & Remediation Actions
1. **Email Gateway Quarantine:** Block sender IP `203.0.113.45` and domains `micros0ft-billing.example.com`, `mailer-dispatch.example.org`, and `login-micros0ft-auth.example.org` at the Secure Email Gateway (SEG).
2. **Mailbox Purge:** Search SIEM/email logs by `Message-ID` and `Subject` to purge any delivered copies across all employee inboxes.
3. **Proxy / Firewall Sinkhole:** Add `login-micros0ft-auth.example.org` to the web proxy/DNS blocklist and check firewall logs for outbound HTTP requests to `203.0.113.45`.
4. **User Impact & Credential Reset:** Identify any recipient who opened the attachment or clicked the link; force immediate password reset and revoke active MFA/OAuth session tokens.
5. **Hardening Recommendation:** Enforce strict DMARC quarantine/reject policies and block inbound `.html`/`.htm` email attachments at the gateway.
