# NasdaqistanIntel

An authenticated daily NASDAQ market dashboard with a keyless, read-only provider news feed, historical date controls, a Forex Factory-inspired news calendar, a news-derived macro calendar, server-proxied intraday data, and weekly VIX history.

Visitors never enter or receive an API key, and there is no user-submitted news endpoint. News uses public RSS feeds by default, with GDELT as a fallback. Optional Alpha Vantage credentials stay in server environment variables and are never included in browser JavaScript.

## Why this is not a GitHub Pages site

GitHub Pages is static hosting. This application needs a Node.js process for registration, encrypted account storage, session cookies, rate limiting, and protected market-provider requests. Keep the source in GitHub and deploy it as a web service.

## Deploy from GitHub

1. Create an empty GitHub repository.
2. Upload every file from this package, including `.github`, `.gitignore`, and `render.yaml`. Do **not** upload the local `data` directory or `.env` file.
3. In Render, choose **New → Blueprint**, connect the repository, and select `render.yaml`.
4. Enter the requested legal operator name, privacy email, and reviewed legal basis.
5. Deploy. Render generates the application master key, attaches persistent account storage, checks `/health`, and deploys future GitHub changes after tests pass.

The default deployment uses a paid persistent disk because account and consent records must survive restarts and deploys. Removing the disk or using ephemeral storage will eventually erase registered accounts.

## Data coverage

- **News:** read-only public Google News and Nasdaq RSS, with GDELT fallback; no key is required. Visitors cannot post or import headlines. Coverage is broad rather than complete, and historical search availability is limited.
- **NASDAQ analysis:** calculated locally from retrieved headlines using transparent keyword and recency rules. It is not a price prediction.
- **Intraday and VIX:** server-side Alpha Vantage connections. The included public `demo` credential may work only for documented examples; premium endpoints can require an eligible site-owner key.

Optional provider keys can be configured in the Render environment as `ALPHAVANTAGE_NEWS_KEY`, `ALPHAVANTAGE_MARKET_KEY`, and `ALPHAVANTAGE_INDEX_KEY`. Visitors still never need to enter them.

## Run locally

On Windows, double-click `start-market-app.cmd`, or run:

```powershell
npm start
```

Then open `http://localhost:4173`. Development automatically creates a local master key under `data/`; production requires an explicit server secret.

Read `SECURE_SETUP.md` before publishing. Complete and legally review the privacy notice before accepting real registrations.
