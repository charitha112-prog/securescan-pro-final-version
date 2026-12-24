# SecureScan Pro — local improved replica with email feedback

This folder is an independent copy for local use. It does not connect to or change the original GitHub repository or deployed site.

## Run locally

1. Install Node.js 18 or newer.
2. Open a terminal in `backend` and run `npm install`.
3. In `backend/.env`, add your Resend API key and a sender address verified in Resend. The feedback recipient is already set to the address supplied for this version.
4. Run `npm start` from `backend`.
5. Open `http://localhost:3000` in a browser.

Feedback is always saved to `backend/feedback.jsonl`. Once email settings are configured, each new submission is also sent to the configured recipient. If the email service is not configured or rejects a message, the form reports that distinction and the local copy is retained. The `.env` file is excluded by `.gitignore` and must not be committed or shared after adding the API key.

## Email setup

This version uses Resend's email API over HTTPS, so it works with Render's free web services, which block outbound SMTP traffic. Create a Resend account, create an API key, and verify a sender address/domain. Put the key in `RESEND_API_KEY` and the verified sender in `RESEND_FROM_EMAIL` in `backend/.env` for local use. Never paste the API key into the source code or send it in chat. Resend's API expects a sender and recipient on the email request; see the [Resend email API](https://resend.com/features/email-api).

For Render, deploy this version as a separate service/source and add `FEEDBACK_TO_EMAIL`, `RESEND_API_KEY`, and `RESEND_FROM_EMAIL` under the service's Environment settings. Render does not automatically deploy this ZIP to the existing service or repository.

## What the scanner checks

- HTTPS on the submitted URL and final redirect destination, including HTTP downgrade.
- Redirect destination changes and excessive redirects.
- TLS connection reachability, HTTP status and selected response headers: HSTS, CSP, framing controls, `X-Content-Type-Options`, Referrer-Policy, Permissions-Policy, COOP, CORP and framework disclosure.
- Selected URL warning signs such as punycode, raw IP hosts, long URLs and deeply nested subdomains.
- Private, loopback and reserved network destinations are blocked to reduce server-side request forgery risk.

The score is a heuristic view of public signals, not a certification or malware/phishing verdict. A missing header is a hardening opportunity and does not itself prove a vulnerability. The scanner does not inspect authenticated application behavior, DNS security records, exploitability, malware, or threat reputation. Network failures are labeled **Unable to Verify**, not High Risk.

## Safer alternatives

The dark interface uses a soft sky-blue glow before scanning, then a subtle green, yellow or red glow for Safe, Moderate Risk or High Risk results. For a small set of recognized services, the app checks curated same-purpose alternatives over HTTPS and lists only those whose sampled header posture score exceeds the scanned site. Results depend on live availability and a limited header comparison; they do not establish that an alternative is safe. Other categories show no alternatives rather than suggesting unrelated search engines.

## Scan history and reports

Scan history stays in the browser's local storage. Completed scans can be downloaded as a PDF report with the URL, scan date, score, risks, recommendations, alternatives and scope note.
