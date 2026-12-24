# WebScan

[![WebScan CI](https://github.com/NuraliyevAzizbek/webscan/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NuraliyevAzizbek/webscan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**v1.1.1** · Python 3.10+ · Linux, macOS and Windows

**English** · [O‘zbekcha](README.uz.md) · [Quick start](#quick-start) · [Security policy](SECURITY.md)

## Project overview

WebScan is a Python CLI for reviewing HTTP responses and TLS configuration on authorized sites. Assess one URL or a short list of pages, trace observations back to their evidence, and review changes over time. An optional Django workspace provides a dashboard and REST API for managing results.

## Project objectives

- Make the network activity of each assessment explicit.
- Keep page evidence and tool provenance when grouping related observations.
- Distinguish an observed configuration issue from an untested control or a confirmed vulnerability.

## Key features

A single HTTP capture can feed multiple analyzers. Multi-page reports retain per-page status, errors and timings alongside origin-level results. Saved assessments support comparison and export without contacting the target again.

## Supported security modules

**Direct URL** means a tool connects to the target. **Passive** describes analysis of captured data. **Offline** uses supplied artifacts. **Import-only** reads existing results from external targets. **Local lab** commands run separately against constrained local fixtures.

| Module | Mode | Evidence and limits |
| --- | --- | --- |
| Security Headers | Native, passive | Header presence, values and technology disclosures |
| Cookie Security | Native, passive | Cookie attributes and likely session or CSRF role. Names alone do not establish purpose |
| Native TLS | Native, direct URL | Negotiated protocol, cipher and certificate |
| HTML Security | Native, passive or offline | Forms, mixed content, resource declarations and integrity metadata |
| Response Policy | Native, passive | Observed CORS and cache policy |
| SSLyze | Direct URL, import, local lab | Opt-in HTTPS inventory using additional TLS connections |
| WhatWeb | Direct URL, import, local lab | Opt-in single-page technology fingerprinting |
| Playwright | Offline, local lab | Captured DOM review and a separate sandboxed browser lab |
| OWASP ZAP | Passive, import, local lab | HAR-based passive analysis without replay, or supplied alerts |
| Nuclei | Passive, import, local lab | Fixed offline response rules or supplied results |
| Nmap | Import-only, local lab | XML host, port and service inventory |
| SQLMap | Import-only, local lab | Supplied CSV results |
| Nikto | Import-only, local lab | Supplied JSON observations |
| pip-audit | Import, opt-in local environment | Python dependency advisories. A live lookup can contact an advisory service |

Availability depends on installed packages and executables. Use `webscan doctor` and `webscan modules` to check the local environment.

![Module availability in a local terminal](docs/images/cli.png)

## Architecture diagram

```mermaid
flowchart LR
    CLI[Typer CLI] --> Scope[URL and scope checks]
    Scope --> HTTP[HTTP capture]
    Scope --> TLS[Origin TLS checks]
    HTTP --> Native[Native response analysis]
    HTTP --> Passive[Optional passive adapters]
    Files[Local evidence] --> Import[Import adapters]
    Native --> Results[Findings and coverage]
    Passive --> Results
    TLS --> Results
    Import --> Results
    Results --> Reports[Reports and history]
    Reports -->|Explicit import| Workspace[Django workspace]
    UI[Dashboard] <--> API[REST API]
    API <--> Workspace
    Workspace <--> DB[(SQLite)]
    Workspace --> Worker[Offline HTML worker]
    Worker --> Workspace
```

## Installation

Use Python 3.10 or newer. CI exercises 3.10 and 3.13. The examples use a POSIX shell from the repository root.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install ".[workspace,pdf]"
webscan version
```

On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1`. For just the CLI, install with `python -m pip install .`. See the [PDF dependency advisory](SECURITY.md#pillow-1300) before enabling PDF export. Optional browser and TLS packages are listed under [Testing](#testing-and-cicd).

## Quick start

Start a loopback server in a separate terminal. Serve only the disposable directory created below.

```sh
demo=$(mktemp -d)
printf '%s' '<title>Local demo</title><h1>Home</h1>' > "$demo/index.html"
printf '%s' '<title>Guide</title>' > "$demo/guide.html"
python -m http.server 8000 --bind 127.0.0.1 --directory "$demo"
```

In a second terminal, activate the environment and run:

```sh
webscan scan http://127.0.0.1:8000/ --profile quick
```

Stop the fixture server with Ctrl+C when finished. All screenshots below use loopback data.

## CLI usage

| Command | Purpose |
| --- | --- |
| `webscan scan --help` | Inspect modules, limits and output options |
| `webscan config --file scope.json` | Validate a local configuration |
| `webscan discover` | Review local HTML or sitemap candidates before approving URLs |
| `webscan history reports` | List saved history |
| `webscan compare before.json after.json --json` | Compare compatible reports and coverage |

## Single-page scanning

```sh
mkdir -p reports
webscan scan http://127.0.0.1:8000/ --profile quick --format json -o reports/scan.json
```

The quick profile reviews headers, cookies and response policy. Standard adds HTML and native TLS. Passive uses the HTTP analyzers plus Playwright, ZAP and Nuclei, which require separate setup. Direct SSLyze and WhatWeb runs require explicit authorization and redirects disabled.

## Multi-page scanning

```sh
printf '%s\n' http://127.0.0.1:8000/ http://127.0.0.1:8000/guide.html > pages.txt
webscan scan http://127.0.0.1:8000/ --pages-file pages.txt --profile quick --parallel
```

The base URL sets the origin. Supply 1–20 full URLs in a UTF-8 file up to 64 KiB. Scheme, host and port must match. Duplicate entries count toward the limit but identical requests are deduplicated. Origin checks run once. Progress goes to stderr.

![Local two-page scan with per-module timings](docs/images/scanner.png)

## Parallel analysis

`--parallel` runs up to three analyzers on the same captured response. Page retrieval and network tools remain sequential. Individual module times can overlap. Use per-tool `--timeout` with parallel analysis. An assessment-wide `--deadline` requires sequential mode.

## Web Dashboard

```sh
webscan workspace init
webscan workspace create-user analyst
webscan workspace serve
```

Open [the local dashboard](http://127.0.0.1:8766/) and sign in. Run `webscan workspace work` in a separate terminal for queued offline HTML jobs. The dashboard manages imported assessments, review states, projects, remediation and trends. **Arbitrary URL scanning from the web UI is unavailable in v1.1.1.**

![Dashboard after importing one local scan](docs/images/dashboard.png)

![Finding detail and review history](docs/images/finding.png)

## REST API

The default base is `http://127.0.0.1:8766/api/`. Check readiness with `GET /api/health/`. Protected endpoints use Django sessions and project permissions. Writes require CSRF protection. See [API documentation](API_DOCUMENTATION.md) for imports, roles and offline jobs.

## Report formats

Keep JSON for page structure and correlation groups. HTML provides a filterable view. CSV and PDF provide flattened exports. Re-exporting a saved report does not rerun the assessment.

```sh
webscan report reports/scan.json --format html -o reports/scan.html
webscan report reports/scan.json --format csv -o reports/scan.csv
webscan report reports/scan.json --format pdf -o reports/scan.pdf
```

![HTML report from a loopback HTTP assessment](docs/images/html-report.png)

## Testing and CI/CD

```sh
python -m pip install ".[dev,workspace,pdf,quality,browser,tls-lab,audit]"
python -m playwright install chromium
python -m pip check
WEBSCAN_REQUIRE_LOOPBACK=1 WEBSCAN_RUN_BROWSER=1 python -m pytest -q -rs
```

The local suite has 309 tests. [Run 51659384389](https://github.com/NuraliyevAzizbek/webscan/actions/runs/51659384389) passed all nine jobs at `e97b05b`, including the OS and Python matrix, scoped quality checks, Chromium and SSLyze integration tests, and Docker smoke testing. CI builds packages. Publishing is manual.

## Security model

Use WebScan only with explicit permission. Validate origins before scanning, including redirect destinations. Configure `require_scope` and `allowed_origins` for an explicit allowlist. A GET request can change server state. Keep credentials out of URLs and review exports before sharing them.

## Known limitations

- Origin checks do not provide DNS pinning or network isolation.
- Static observations cannot establish exploitability. Missing tool coverage must be reviewed separately.
- The workspace server is intended for local use. The optional PDF dependency has an [open advisory](SECURITY.md#pillow-1300).
- External binaries, platform support and lab prerequisites vary by tool.

## Roadmap

[The v1.2.0 proposal](ROADMAP.md) covers authorized web-based assessments, isolated execution and job controls. These are future design goals.

## Documentation

[Architecture](ARCHITECTURE.md) · [User guide](USER_GUIDE.md) · [Testing](TESTING.md) · [Deployment](DEPLOYMENT.md) · [Security](SECURITY.md) · [Release verification](RELEASE_VERIFICATION.md) · [Open issues](PENDING.md) · [Changelog](CHANGELOG.md)

## License

WebScan is distributed under the [MIT License](LICENSE). Copyright (c) 2026 Azizbek Nuraliyev. Third-party dependencies retain their own licenses.

## Author

[Azizbek Nuraliyev](https://github.com/NuraliyevAzizbek)
