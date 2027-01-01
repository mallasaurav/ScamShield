# ScamShield

**[Try the live demo](https://scamshield-yykt.onrender.com/)** · [Service health](https://scamshield-yykt.onrender.com/health)

The free Render instance can take a minute to wake up. Start with the built-in samples and keep personal information out of the demo.

ScamShield checks suspicious messages, email text and web addresses. Each result shows a risk estimate, the points behind it and a suggested next step. **A low score never guarantees safety.**

[Features](#features) · [Architecture](#architecture) · [Setup](#local-setup) · [Evaluation](#evaluation) · [Deployment](#deployment) · [Privacy](#security-and-privacy)

![ScamShield home dashboard with no saved scans](docs/screenshots/home.png)

## Features

- **Message Scanner** combines English-language warning signs with an optional SMS spam classifier. Paste plain text or load a built-in example.
- **URL Scanner** parses HTTP and HTTPS addresses offline. It never opens links, resolves hosts or follows redirects.
- **Home and Analytics** show real saved results for the last 7 or 30 calendar days in the browser's time zone. Toggle risk series in the Chart.js legend.
- **Scan History** lets you opt out per scan, delete one entry or clear the session. The About page explains privacy and scoring.
- Responsive navigation, light and dark themes, and reduced-motion support.

### Product walkthrough

These screenshots come from the automated browser run. The analytics chart shows the four saved sample scans from one test session.

| Message analysis | Offline URL analysis |
| --- | --- |
| ![High-risk account message with a point breakdown](docs/screenshots/message.png) | ![A numeric destination hidden behind user information](docs/screenshots/url.png) |

<details>
<summary>View the analytics dashboard in light mode</summary>

![Four sample scans grouped by day and risk](docs/screenshots/analytics.png)

</details>

## Architecture

```text
Browser (HTML5, CSS, JavaScript, bundled Chart.js)
    │ same-origin JSON + signed session cookie
    ▼
Gunicorn → Flask application factory (app.py)
    ├── detection.py → URL parser or message rules + optional sklearn pipeline
    └── SQLite → session-scoped metadata → history and browser analytics

UCI ZIP → checksum verification → train.py → instance/model.joblib
```

The training process is separate from requests. Flask renders six pages with Jinja. The JavaScript client renders findings as text. No third-party API key is required.

## Local setup

Use Python 3.12 to match CI. On macOS or Linux, run these commands from a terminal.

```sh
git clone https://github.com/mallasaurav/ScamShield.git
cd ScamShield
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python train.py
flask --app app run
```

Open [localhost:5000](http://localhost:5000). Skip training for rules-only operation. To train offline, pass the downloaded UCI archive as the first argument to `python train.py`. Restart the server after training. The header reports which mode is active.

### Configuration

Export variables in the shell or configure them on your host. See [.env.example](.env.example). The app does not automatically read dotenv files.

| Variable | Purpose |
| --- | --- |
| SECRET_KEY | Set a stable, private random value in production. Generate with `python -c "import secrets; print(secrets.token_hex(32))"`. The local fallback changes at process startup. |
| COOKIE_SECURE | Set to 1 behind HTTPS. Leave unset for local HTTP. |
| DATABASE | SQLite file path in a writable directory. Defaults to instance/history.db. |
| PORT | Docker listener port, default 8000. |

## Try a scan

1. In Message Scanner, try **Urgent! Verify your password immediately.** Pressure adds 25, the action prompt adds 25 and the credential reference adds 40. The model may add further points.
2. In URL Scanner, try `http://bank.example@192.0.2.1/login`. The actual host is a documentation IP address. HTTP, user information, the numeric host and login wording trigger warnings.
3. Compare with `https://example.org`. Disable saving to keep that scan out of Analytics.

Points add up to a maximum of 100. Low covers 0–29, medium 30–64 and high 65–100. The weights are heuristics. They do not estimate a calibrated probability of fraud. Bare domains assume HTTPS.

## Model and data

[SMS Spam Collection](https://doi.org/10.24432/C5CC84) by Tiago A. Almeida and José María Gómez Hidalgo (2011), UCI Machine Learning Repository, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Training lowercases text, normalizes whitespace and deduplicates messages before a stratified 80/20 split with seed 42. It fits TF-IDF unigrams and bigrams and class-balanced logistic regression on the training partition. The script prints held-out precision, recall, F1 and support. Raw messages and model files stay out of Git.

Spam estimates at or above 0.60 add 15 points, rising to 30 at 0.85. Older SMS examples poorly represent modern phishing, multilingual text and long emails. Legitimate security notices can trigger warnings. Obfuscation, compromised legitimate domains and redirects can evade detection. URL checks cannot determine site reputation or inspect content.

## Evaluation

The local warning-strict training run used 1,032 held-out SMS messages. The table reports the classifier alone. The full rule-based score and URL scanner have no measured accuracy on this dataset.

| Class | Precision | Recall | F1 | Support |
| --- | ---: | ---: | ---: | ---: |
| Legitimate SMS | 0.992 | 0.987 | 0.989 | 904 |
| Spam | 0.910 | 0.945 | 0.927 | 128 |

Overall accuracy was **98.2%**. Only 128 held-out examples were spam. The split removes exact normalized duplicates, but related campaigns may appear in both partitions. A newer independent corpus would provide a stronger estimate of real-world performance.

## Testing

| Local verification | Observed result |
| --- | --- |
| Pytest with trained model | 38 passed |
| Pytest without a model | 37 passed, 1 model-only test skipped |
| Chrome with Gunicorn | Passed at 375, 768 and 1360 px |
| Training with warnings promoted to errors | Passed, finite coefficients and held-out predictions |

Run from a fresh checkout in the activated environment after installing requirements.


```sh
python -W error -m pytest -q
python -W error train.py
python -W error -m pytest -q
```

[GitHub Actions](.github/workflows/tests.yml) tests a fresh rules-only installation, trains from the pinned archive and repeats the suite with ML enabled. The model test skips when no artifact exists. Tests cover score boundaries, validation, offline parsing, page responses, privacy, deletion, session isolation and model integrity. CI and Docker training require access to UCI. Check upstream provenance before accepting any changed archive checksum.

### Browser and container regression tests

The separate container job builds the Dockerfile, runs its default Gunicorn command and checks the app with Playwright. To reproduce, start the Docker container below and use a second terminal in your virtual environment.

```sh
python -m pip install playwright==1.60.0
python -m playwright install chromium
TEST_URL=http://127.0.0.1:8000 python tests/browser.py
```

The test uses a new browser context at each width. It checks all six pages, error messages, sample classifications, unsaved scans, chart periods, theme persistence, deletion and unexpected outbound requests.

## Deployment

```sh
docker build -t scamshield .
docker run --rm -p 127.0.0.1:8000:8000 -e SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')" scamshield
```

### Render Blueprint

1. Confirm the [Actions runs](https://github.com/mallasaurav/ScamShield/actions) pass.
2. Sign in to the [Render Dashboard](https://dashboard.render.com/), select **New → Blueprint** and connect GitHub. Grant access to this repository.
3. Click **Connect** beside `mallasaurav/ScamShield`. Name the Blueprint `scamshield`, choose `main` and leave the Blueprint path as `render.yaml`.
4. Review [render.yaml](render.yaml). Expect one free Docker web service, health path `/health`, a generated SECRET_KEY and COOKIE_SECURE set to 1. The Dockerfile supplies the build and start commands.
5. Click **Deploy Blueprint**. Follow the service logs through dataset verification, training and Gunicorn startup. The image uses the PORT assigned by Render.
6. Open the HTTPS service URL shown in Render. Append `/health` and confirm HTTP 200 with `status` equal to `ok` and `mode` equal to `ml`. This checks database access and model presence.
7. Scan both sample types. Verify results appear in Analytics, delete them in History and refresh to check removal.

The [free plan](https://render.com/docs/free) is for portfolio demonstrations. Instances can spin down when idle. Local SQLite history can disappear on spin-down, restart or redeployment. For durable storage, use a paid single instance with a writable disk mounted at `/data` and DATABASE set to `/data/history.db`. Keep the trained model in the image. Before handling real public traffic, configure edge abuse protection, monitoring and backups. Review [Render's Blueprint guide](https://render.com/docs/infrastructure-as-code) before changing the service plan.

## Security and privacy

- Submissions reach the Flask server. Redact personal information and secrets first. Use HTTPS and disable request-body logging at proxies and monitoring services.
- Message text and URLs are excluded from SQLite. Only score, type, timestamp, record ID and a random session identifier are stored when saving is enabled. Theme preference uses local storage.
- The signed browser cookie grants access to that session's history. Clear shared-device history before closing the session. Losing the cookie or rotating the key can make old entries inaccessible.
- Each session keeps up to 500 scans. History requests purge records older than 30 days across sessions. Idle databases need scheduled cleanup for strict retention deadlines. Deletion is logical and does not erase backups.
- The server limits API calls to 60 per session and 600 across each worker per fixed minute. These in-memory counters reset on restart. A new session can bypass the session quota.
- The API requires a same-origin custom header and session. Inputs are bounded at 10,000 message characters or 2,048 URL characters and 64 KiB per request. The app sets a restrictive content security policy.
- Load only trusted, locally trained joblib artifacts. Deserialization can execute code. Keep the instance directory private.

## Future improvements

Evaluate on recent, independently labeled phishing corpora, measure errors across languages, add automated browser regression tests and support scheduled retention cleanup.

Application code uses the [MIT license](LICENSE). Bundled Chart.js 4.4.9 retains its [license](static/chart.LICENSE).
