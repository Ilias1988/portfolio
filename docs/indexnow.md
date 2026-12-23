# Automatic search-engine notifications

The production GitHub Pages workflow notifies IndexNow after a successful deployment.
No manual submission is required when publishing a guide, lab, or write-up.

`npm run build` generates `dist/indexnow-manifest.json` from the generated sitemap index
and its child sitemaps. Only listed public HTML pages are included; noindex pages are skipped.
Each page has a content fingerprint. Before deployment the workflow reads the previous
live manifest; after deployment it checks that the new manifest matches the deployed commit,
compares fingerprints, and submits added, changed, and removed URLs in batches of at most 10,000.
An initial deployment without an existing manifest submits all listed public pages.

The ownership key is published at `/indexnow-key.txt`; it is a site verification token,
not an account password. Do not remove it while using this integration. The workflow
checks the live key before submitting to `https://api.indexnow.org/indexnow`.
IndexNow shares notifications with participating engines, including Bing and Yandex.
Google Search Console and webmaster-account verification are separate.

Transient network failures, HTTP 429, and server failures are retried. A temporary HTTP 403
while a newly published ownership key propagates is retried up to five times at 15-second intervals. Notification failures
produce workflow warnings without rolling back or blocking the successful Pages deployment.
Inspect the notification step after a warning; accepted requests return HTTP 200 or 202.
Acceptance does not guarantee crawling, indexing, or ranking. Keep sitemap submission enabled.

Checks: `npm run test:indexnow`, `npm run check`, and `npm run build`.

To retry submission of all current public pages, run the deployment workflow manually
with `indexnow_resubmit_all` enabled. Normal pushes only submit changed URLs.
