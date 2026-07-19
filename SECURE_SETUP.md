# Secure NasdaqistanIntel

This folder is a small Node.js web application. Run it as a server; do not publish `nasdaq-daily-brief.html` by itself if you need accounts, the read-only provider news feed, or protected server-side market connections.

## Local setup

The easiest option on Windows is to double-click `start-market-app.cmd`. It starts the server and opens `http://localhost:4173`. Keep its terminal window open while using the application.

For a manually configured installation:

1. Install Node.js 24 or newer.
2. Copy `.env.example` to `.env`.
3. Generate a master key in PowerShell:

   ```powershell
   node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))"
   ```

4. Put that output in `APP_MASTER_KEY`. Keep it outside source control and backups that are not encrypted.
5. Complete the operator, privacy-contact, hosting, and legal-basis fields. Have the policy reviewed for your jurisdiction before accepting public registrations.
6. Start the app:

   ```powershell
   npm start
   ```

7. Open `http://localhost:4173`.

If no `.env` or `APP_MASTER_KEY` exists during local development, the server now creates `data/development-master.key` automatically. Production still refuses to start without an explicit `APP_MASTER_KEY`.

No third-party npm packages are required. Node's built-in SQLite support stores data in `data/secure-market.sqlite` by default.

## Production requirements

- Set `NODE_ENV=production` and an HTTPS `PUBLIC_ORIGIN`.
- Put the process behind a maintained HTTPS reverse proxy and keep the application port private.
- Set `TRUST_PROXY=true` only when the application is directly behind a trusted proxy that replaces the client-supplied `X-Forwarded-For` header.
- Store `APP_MASTER_KEY` and any paid `ALPHAVANTAGE_INDEX_KEY` in the host's secret manager, never in HTML, Git, browser storage, or client-side JavaScript.
- Persist and encrypt the `data` directory and its backups. Restrict filesystem and server-admin access.
- Add monitoring, dependency/runtime patching, database backups and restore tests, log redaction, and an account-deletion workflow before a public launch.
- If the master key is lost, encrypted emails cannot be recovered. Rotating it requires a planned data migration.
- The Alpha Vantage `demo` key is public and is included only as a default. The `INDEX_DATA` endpoint is classified as premium, so a paid/eligible server-side key may be necessary.

## Implemented controls

- scrypt password verification with `N=2^17`, `r=8`, `p=1`, a unique salt, and a server-held pepper
- AES-256-GCM email encryption plus a separate keyed HMAC lookup index
- opaque seven-day sessions stored server-side; HttpOnly, SameSite=Strict cookies and Secure cookies in production
- same-origin enforcement on account-changing requests and a per-session CSRF token for logout
- ten failed password attempts per account in a rolling hour, plus a 50-attempt network guardrail
- versioned privacy-policy acceptance recorded during registration
- read-only provider news API; user-submitted headlines are not accepted
- the shared Alpha Vantage credential remains server-side and is never returned by the API

This implementation is a strong starting point, not a substitute for a professional security review, privacy review, operational controls, or applicable breach-response procedures.
