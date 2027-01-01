# Syravon Sentinel v0.2

**Syravon Sentinel** is an AI-assisted, passive security-assessment starter for assets you are explicitly authorized to assess.

> **Safety and scope:** This release performs low-impact checks only. It does not exploit vulnerabilities, brute-force credentials, bypass controls, or crawl a target. Its findings are observations and must be manually validated; they are not proof of exploitable vulnerabilities.

## Features

- FastAPI dashboard and JSON API
- Command-line interface (CLI)
- Server-side exact-host authorization for public and internal targets
- DNS resolution validation and IP-pinned HTTP(S) connections
- Single-request checks for selected HTTP security headers, HTTPS usage, and cookie attributes
- SQLite-backed scan history and finding review statuses
- HTML assessment report export
- Optional AI-generated summary using Ollama or the OpenAI API

## Requirements

- Python 3.10 or newer
- pip
- Network access to the explicitly authorized target
- Optional: Ollama running locally, or an OpenAI API key for AI summaries

## Quick start (Linux)

```bash
git clone https://github.com/syravon/syravon-sentinel.git
cd syravon-sentinel

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt

cp .env.example .env
```

Edit `.env` only if you want AI summaries. For Ollama, ensure the Ollama service and selected model are available. For OpenAI, set `AI_PROVIDER=openai` and provide `OPENAI_API_KEY` in your local `.env` file. **Never commit `.env` or API keys.**

## Run the dashboard

```bash
uvicorn sentinel.api:app --host 127.0.0.1 --port 8001
```

Open <http://127.0.0.1:8001>.

The API currently has no authentication layer. Keep it bound to `127.0.0.1`; do not expose it to a public or untrusted network.

## Run a passive CLI scan

Only scan assets for which you have explicit written authorization. The dashboard and CLI use the same server-side authorization configuration in `.env`.

Example CLI command:

```bash
python -m sentinel.cli scan https://example.org --output sentinel-report.json
```

The CLI writes a JSON report to the selected output path.

## Configure authorized scan scope

After copying `.env.example` to `.env`, configure the exact hostnames and, if needed, internal CIDR ranges that the server is permitted to assess.

```dotenv
SYRAVON_PUBLIC_HOSTS=example.org
SYRAVON_INTERNAL_HOSTS=internal.example.local
SYRAVON_INTERNAL_CIDRS=192.168.1.0/24,10.0.0.0/8
```

- Use comma-separated values for multiple hosts or networks.
- Hostnames are matched exactly; wildcard matching is not supported.
- Public hosts must resolve only to globally routable IP addresses.
- Internal hosts must resolve only to private IP addresses within the configured CIDR ranges.
- Every resolved IP address is validated before a connection is made.
- Internal hostnames require at least one configured internal CIDR range.
- Missing or empty authorization configuration denies scans by default.
- Keep `.env` private and never commit it.

## Run tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Data and privacy

- Scan history is stored locally in `sentinel.db`, created at runtime.
- The database is intentionally excluded from Git.
- AI summaries may send report content to the configured AI provider. Do not submit confidential client data unless your engagement terms and provider configuration permit it.
- Keep local `.env` files, generated reports, and client data out of public repositories.

## Project layout

Project source is organized under `sentinel/` and tests under `tests/`.

## Limitations

- The scanner is intentionally passive and performs a single direct HTTP request per scan.
- It does not follow redirects or crawl linked pages.
- Automated observations can be false positives or incomplete.
- This is an MVP, not a substitute for a full penetration test or a comprehensive security audit.
- The API is intended for local development and does not currently implement user authentication.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting guidance.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for the complete license text.
