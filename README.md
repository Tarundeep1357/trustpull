# TrustPull

**Review a GitHub repository before you add it to your project.** TrustPull is an early-stage repository review website with a companion Chrome and Edge side-panel prototype. It gathers explainable security and maintenance signals, checks supported locked dependencies against OSV advisories, and lets you compare a repository with the stack and project goal you enter. An opt-in AI advisor can generate project-specific guidance when an OpenAI API key and model are configured on the server.

Trying the preview? [Send product feedback](https://github.com/Tarundeep1357/trustpull/issues/new?template=feedback.yml). Please do not include private code, credentials, or sensitive personal data.

> TrustPull is a review aid, not a malware verdict or a guarantee that code is safe. Read the limitations below before relying on a report.

## Preview

The website, extension, and pricing images below were captured from the running local build on December 18, 2026. The two report images show stored scan snapshots from this project, not scans run during screenshot capture or current assessments: [distributed-ai-inference-cloud](demo/distributed-ai-inference-cloud.json) and [OWASP NodeGoat](demo/owasp-nodegoat.json). Re-scan a repository for current results. The extension image is a design preview; the plans image reflects the current early-access pricing page, where paid plans are not available to purchase.

### Website

![TrustPull website homepage with repository scan form and saved report examples](screenshots/trustpull-home.png)

### Stored repository scan examples

**YES — `Tarundeep1357/distributed-ai-inference-cloud`**

![Stored TrustPull scan snapshot for distributed-ai-inference-cloud with a cautious YES recommendation](screenshots/trustpull-sample-yes.png)

**NO — `OWASP/NodeGoat`**

![Stored TrustPull scan snapshot for OWASP NodeGoat with a NO recommendation](screenshots/trustpull-sample-no.png)

### Browser side panel

![TrustPull browser extension side-panel preview](screenshots/trustpull-extension.png)

### Plans page

![TrustPull plans page preview](screenshots/trustpull-plans.png)

## What it checks

For public GitHub repositories, TrustPull inspects repository metadata and selected source and configuration files. Reports can include:

- Install and build script signals, risky GitHub Actions settings, suspicious code patterns, and credential-shaped strings with evidence redacted.
- Supported exact-version dependency advisories from OSV for npm, PyPI, crates.io, and Packagist lockfiles, plus exact-pinned `requirements.txt` entries.
- An available OpenSSF Scorecard result, which may be missing or stale.
- Repository maintenance clues such as archived status and last push time.
- Project context clues such as requested stack evidence and exact goal-word overlap. These are separate clues, not a safety or compatibility score. Optional project-fit suggestions explain what the visible evidence can and cannot establish. An opt-in language-model advisor can produce a natural-language assessment from the user goal and repository metadata; it does not receive repository source files.

The website can also inspect a small ZIP upload in memory. ZIP contents are uploaded to the TrustPull server for analysis; the scanner does not execute or deliberately persist the archive. A warning appears before upload. Do not upload confidential code, credentials, or personal data. Reports are saved in the current browser's local storage and do not sync between devices. A completed report can be exported as JSON or printed/saved to PDF from the browser.

## Run the website locally

The website and API use Python 3.9 or later plus `certifi` for trusted HTTPS connections to GitHub and advisory services. Install the one dependency once from the repository root.

### macOS

1. Install Python 3 if needed from [python.org](https://www.python.org/downloads/macos/) or with Homebrew.
2. Open Terminal and change into the folder containing `server.py`:

   ```sh
   cd /path/to/trustpull
   python3 --version
   python3 -m pip install -r requirements.txt
   python3 server.py
   ```

3. Open <http://127.0.0.1:4173> in Safari, Chrome, Firefox, or Edge.

### Windows 10 or 11

1. Install Python 3 if needed from [python.org](https://www.python.org/downloads/windows/). In the installer, enable **Add Python to PATH**.
2. Open PowerShell and change into the folder containing `server.py`:

   ```powershell
   cd C:\path\to\trustpull
   py --version
   py -m pip install -r requirements.txt
   py server.py
   ```

3. Open <http://127.0.0.1:4173> in Edge, Chrome, Firefox, or another current browser.

Keep the terminal window open while using the site. Press `Ctrl+C` in that window to stop the local server. The website needs internet access to query public GitHub, OSV, and available Scorecard data. If port 4173 is already in use, set another port before starting:

- macOS: `PORT=4174 python3 server.py`
- Windows PowerShell: `$env:PORT=4174; py server.py`

Then visit <http://127.0.0.1:4174>. The health endpoint is `/api/health`; scans are submitted to `POST /api/scan`.

## Install the browser extension prototype

The extension is a Manifest V3 side panel for **Chrome and Microsoft Edge** on macOS and Windows. It is not currently packaged for Safari or Firefox. Keep the TrustPull server running before choosing **Analyze** in the extension.

### Chrome on macOS or Windows

1. Start the local website and API using the instructions above.
2. In Chrome, open <chrome://extensions>.
3. Turn on **Developer mode**.
4. Choose **Load unpacked** and select this repository's `extension` folder.
5. Open a public GitHub repository and choose the TrustPull extension icon to open its side panel.

### Microsoft Edge on macOS or Windows

1. Start the local website and API using the instructions above.
2. In Edge, open <edge://extensions>.
3. Turn on **Developer mode**.
4. Choose **Load unpacked** and select this repository's `extension` folder.
5. Open a public GitHub repository and choose the TrustPull extension icon to open its side panel.

If the extension icon is hidden, use the browser's Extensions menu to pin it. The current extension calls `http://127.0.0.1:4173`; it is intended for local development. Before a public release, deploy the API over HTTPS, set `API_BASE` in `extension/sidepanel.js` to that API address, and update the extension's host permissions in `extension/manifest.json` to match.

See [extension/README.md](extension/README.md) for extension-specific details and troubleshooting.

## Compatibility at a glance

| Component | macOS | Windows | Notes |
| --- | --- | --- | --- |
| Website | Safari, Chrome, Edge, Firefox | Edge, Chrome, Firefox | Use a current browser; run the Python server locally or deploy it. |
| Browser extension | Chrome, Edge | Chrome, Edge | Unpacked development prototype; not a store release. |
| Safari extension | Not available | Not applicable | Requires a separate Safari Web Extension package and review. |
| Firefox extension | Not available | Not available | Requires separate packaging and browser-specific testing. |

## Authentication and configuration

Google, Apple, email/password, phone-code, and password-recovery flows use Supabase Auth with PKCE. They remain unavailable until a Supabase project and provider credentials are configured; see [AUTH_SETUP.md](AUTH_SETUP.md). The public `/api/config` endpoint only returns a validated HTTPS project URL and anon/publishable key; service-role and secret keys are rejected. New passwords require at least 12 characters in the UI, but the Supabase project must enforce its own password rules, email verification, CAPTCHA, and provider rate limits. Sign-in does not currently gate scans or protect reports. Pricing is now explicitly preview-only: the free public scanner is available, but paid plans, subscriptions, trials, and team workspaces cannot be purchased. Optional AI project advice requires server-side `OPENAI_API_KEY` and `OPENAI_MODEL` values. The configured model provider receives the user’s goal plus repository name, description, language, and fit signals only when the user clicks **Generate AI suggestions**; source code is not included.

## Privacy and security contact

The website's **Privacy** page describes current preview data flows, storage, and clearing local scan history. The site's privacy notice and Terms page are early-access drafts, not lawyer-reviewed final policies. See the [public beta legal review checklist](LEGAL_REVIEW_CHECKLIST.md) and [SECURITY.md](SECURITY.md). Complete the operator identity, contact, data-retention, deletion, and provider details with qualified counsel before broad account signup, accepting confidential code, or charging users.

## Private product usage analytics

The public site asks visitors to opt in before sending usage events. It counts one visit per opted-in browser tab session, successful GitHub/ZIP scans, and successful sign-ins. For anonymous visitors, only a server-side SHA-256 hash of a random browser ID is stored; no name or email is collected. For signed-in users who opted in, the owner-only report may show their Supabase account display name and event timestamps. Analytics events do **not** contain repository URLs, source files, emails, or IP addresses. Detailed event rows are limited to 90 days; daily totals without names or IDs are kept for up to 365 days. These are directional product metrics, not billing records.

The owner report is a separate static app in [`analytics-portal/`](analytics-portal/), with no link from the public scanner. It can be hosted on any static web host. Configure its public Supabase URL/key and scanner API origin in `analytics-portal/portal-config.js`; that file must never contain a service-role key. The portal receives inserts through Supabase Realtime WebSockets. Database RLS only allows the owner UUID registered in `trustpull_analytics_owners` to read event changes; the scanner's backend uses the service-role key for writes and summaries. Vercel adapters remain optional; the same routes are served by `python server.py` on a regular Python host.

To activate analytics:

1. Apply [`supabase/migrations/20261217_trustpull_usage_analytics.sql`](supabase/migrations/20261217_trustpull_usage_analytics.sql), then [`supabase/migrations/20261218_trustpull_realtime_owner.sql`](supabase/migrations/20261218_trustpull_realtime_owner.sql) in Supabase. Enable the `pg_cron` extension if it is not already enabled.
2. In Supabase Auth, find your owner user's UUID and run the insert statement at the bottom of the second migration. That UUID is the only account permitted to read events and summary data.
3. Set `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `TRUSTPULL_PUBLIC_SITE_ORIGIN`, and `TRUSTPULL_ANALYTICS_PORTAL_ORIGIN` on the Python server. Never place the service-role key in client code. Add Upstash variables if you run multiple backend instances and need shared rate limiting.
4. Set the public Supabase URL, anon/publishable key, and backend origin in `analytics-portal/portal-config.js`; deploy that folder as a separate static site. Configure CORS for that exact portal origin.

Each completed opted-in scan is stored immediately; Supabase Realtime pushes the insert to the open owner portal over WebSocket. The database handles 90-day event cleanup and 365-day aggregate cleanup through Supabase Cron, so neither storage nor live updates rely on Vercel. Anonymous scans appear as short-lived hashed browser groups without names or visible IDs. Disabling analytics stops new events and requests deletion of this browser's events and, if signed in, that account's detailed rows. Daily totals contain no user or browser IDs and may remain up to 365 days.

This workspace does not have your Supabase credentials, so the migrations and runtime configuration still need to be applied in your account before live data appears. A different signed-in user will not pass the database owner check.

## How a scan works and what it can establish

A GitHub scan is pinned to the commit SHA returned by GitHub, then TrustPull fetches a bounded set of tracked text files at that exact commit. It does not clone the repository or execute its code. A ZIP scan is parsed in memory on the server and is also never executed. The report records a scan ID, scanner version, timestamp, commit (for GitHub), inspected-file and byte counts, read failures, and any coverage limits. GitHub metadata requests retry transient network and server errors twice; a persistent unexpected failure gets a reference ID that appears in the UI and server log.

The current checks are a mix of:

1. **Exact-version advisory matching:** supported lockfile entries are submitted to OSV. This identifies published advisories matching package/version data; it does not prove exploitability in this application. At most 120 distinct package versions are queried and at most 20 advisory records are expanded per scan. Reports disclose capped or omitted results.
2. **In-house static patterns:** selected secret-shaped strings, install hooks, shell and dynamic-execution calls, and GitHub Actions settings are matched in inspected text. These are heuristics and can miss variants or flag harmless examples. Evidence is redacted for recognized credential formats, but users should not upload private repositories or secrets.
3. **External repository signals:** available OpenSSF Scorecard data is shown with its date and source. It can be missing or stale and is not a code scan.
4. **Optional experimental ML:** a small repository-level model can add a review signal for supported Python and JavaScript-family source. It is not the primary detector, is not independently validated for real-world malware detection, and cannot determine that code is safe.

Every finding has a stable rule ID derived from its title, plus its severity, file/path, explanation, and available evidence. Where possible, the UI links to the exact file at the scanned commit. Severity is for triage, not a probability or risk score. The report also gives a binary install recommendation: a **NO** means high/review signals remain or scan coverage is incomplete; a cautious **YES** means no configured blockers were found in the supported completed checks. Neither result guarantees safety, and the report tells the user to inspect the evidence.

### How detection quality is measured

The checked-in offline benchmark is a small **synthetic regression corpus**. It helps catch changes to the configured patterns; it is not representative of real repositories and does not establish production precision, recall, or malware-detection accuracy. Do not advertise a percentage accuracy based on it. Before making reliability claims, expand to a legally usable corpus with independently reviewed labels, include diverse languages and benign lookalikes, report false positives and false negatives separately, and have an independent security reviewer assess the methodology. See the benchmark commands below.

## Important security and product limits

TrustPull is a functional MVP, not a production security service. Static pattern checks can miss harmful behavior and can flag benign code. Dependency advisories indicate known published issues, not whether a vulnerable component is exploitable in a specific project. Scorecard data may be absent, stale, or incomplete. A scan does not execute code, inspect binaries, OCR images or scanned PDFs, sandbox a build, verify provenance, examine full Git history, resolve every dependency ecosystem, or retrieve private GitHub CodeQL and secret-scanning alerts. A missing finding does not mean a repository is clean. Only public GitHub repositories are supported, and API limits apply. The source-pattern checks are TrustPull heuristics; no independently reviewed real-world detection rate has been established.

The scanner bounds source inspection to 2,000 eligible files and 32 MB of text per scan. ZIP reviews are limited to 8 MB compressed locally (4 MB in the Vercel preview), 32 MB expanded, 2,000 entries, and selected text files. Reports indicate when a limit is reached. ZIP contents are processed in memory and are not executed or saved by the server. The experimental TF-IDF/logistic-regression model is a separate, limited signal for supported Python and JavaScript-family files; it is not a malware verdict. See [AI_MODEL_PLAN.md](AI_MODEL_PLAN.md) and [MODEL_TRAINING.md](MODEL_TRAINING.md). The project-advice feature uses a configured pretrained model for inference; it does not fine-tune or learn from user prompts. Any future training requires a separately consented and reviewed dataset.

Before company reliance or unrestricted public use, TrustPull still needs durable abuse controls across serverless instances, queue-backed scan isolation, security and privacy review, a retention/deletion policy, operational monitoring and incident response, and independent detection-quality evaluation. Integrations with mature secret/SAST/SCA scanners, binary analysis, sandboxing, and signed provenance checks are not implemented in this version. Do not use a TrustPull result as the sole basis for running untrusted code.

## Deploy a feedback preview on Vercel

The repository includes Vercel Function adapters under `api/` and a `vercel.json` configuration. Vercel serves the website files and runs the Python scan endpoints as serverless functions; it does not run the long-lived `server.py` process or use the included Dockerfile for this deployment.

1. Import `Tarundeep1357/trustpull` as a project in Vercel.
2. Keep the project root at the repository root. The repository's `vercel.json` configures the API functions and routes.
3. Deploy, then check `https://<your-deployment>/api/health` for an `ok: true` response.
4. Open the deployment URL and try a public GitHub repository scan and a ZIP review.

The repository is configured as an early-access preview, not unrestricted production traffic. Before deploying scans publicly, create an Upstash Redis database and configure `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` in Vercel. Hosted scan endpoints fail closed if this shared limiter is missing or unreachable. Set a GitHub fine-grained token with public repository read access as `GITHUB_TOKEN` to avoid relying on GitHub's low unauthenticated API quota. Keep both values server-side and redeploy after setting them.

Check `/api/health` for readiness. It returns `ok: false` and HTTP 503 until the shared limiter is configured and reachable; when ready, it indicates whether optional GitHub API access, sign-in, and AI advice are configured. The local development server uses a process-local in-memory throttle, which is suitable only for local testing. Set `TRUSTPULL_SCAN_LIMIT_PER_MINUTE` between 1 and 120 to change the per-minute limit. Vercel ZIP uploads remain limited to 4 MB. The current extension still targets localhost and is not configured for this deployment. Set Supabase production redirects and auth configuration as described in [AUTH_SETUP.md](AUTH_SETUP.md) before enabling sign-in.

The free Vercel Hobby plan is limited to personal, non-commercial use; review Vercel's current [Hobby terms and limits](https://vercel.com/docs/plans/hobby) before sharing commercially. Billing, saved cross-device history, and team accounts are not implemented; the pricing page clearly marks paid plans unavailable. Before relying on TrustPull as a public security service, add operational monitoring, privacy and retention terms, queue-backed scan isolation, and independent security and detection-quality reviews.

## Automated checks

GitHub Actions runs Python compilation, unit tests, and the synthetic scanner benchmark on pushes and pull requests. Workflow actions are pinned to verified commit SHAs and Dependabot checks action and Python dependencies weekly. See [.github/workflows/ci.yml](.github/workflows/ci.yml).

## Development checks

The repository includes an offline synthetic regression benchmark and unit tests. These check implementation behavior, not real-world detection accuracy. To run them locally:

```sh
python3 benchmarks/run_scanner_benchmark.py --strict
python3 -m unittest discover -s tests -v
```

On Windows, use `py` in place of `python3` if that is how Python is installed:

```powershell
py benchmarks/run_scanner_benchmark.py --strict
py -m unittest discover -s tests -v
```

## Brand

TrustPull is a working name. Check trademark, domain, and browser-store availability before investing in a global launch.
