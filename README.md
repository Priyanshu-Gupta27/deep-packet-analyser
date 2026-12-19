# Deep Packet Analyzer

A web-based Deep Packet Inspection and network traffic analysis system powered by a C++ packet analyzer and FastAPI.

## Overview

Upload a classic Ethernet PCAP to inspect packet metadata, directional flows, protocol categories, and traffic summaries through a static browser UI. Analysis uses the existing C++ packet parser and DPI extractors through a small JSON adapter.

## Features

- PCAP upload with a configurable size limit and clear unsupported-format errors.
- Overview metrics, protocol distribution, traffic timeline, and endpoint/port rankings.
- Searchable, filterable, sortable, paginated packet explorer with packet detail view.
- Directional flow table and protocol category breakdown.
- Capture-local unsupervised flow anomaly detection with IsolationForest and clearly labeled heuristic threat indicators.
- Security & AI dashboard with risk assessment, cleartext/port scan/high-volume alerts, and anomalous flow details.
- Offline IPv4 enrichment for local ranges and selected public DNS, cloud, and CDN networks.
- Executive audit report endpoint with JSON download and print-to-PDF export.
- Same-origin static frontend, API, and analyzer in one service.

## Screenshots

Screenshots are not included yet. Capture the upload screen, Overview after analyzing `test_dpi.pcap`, Packet Explorer, Flows, and Protocols views; save them under `docs/images/` and add the resulting images here.

## Architecture

```text
PCAP
  ↓
Web UI
  ↓
FastAPI
  ↓
C++ DPI Adapter
  ↓
Existing Packet Parser / DPI Extractors
  ↓
Structured Analysis Results
```

FastAPI serves the static UI and invokes the analyzer with a unique temporary capture path. The existing CLI engine and its blocking behavior are separate from this read-only web adapter.

After packet parsing, FastAPI derives directional flow counts, byte totals, and durations from the returned packet records. `backend/app/ml.py` extracts six numeric features and fits a capture-local scikit-learn IsolationForest when at least four flows are available. Smaller captures receive baseline heuristic scoring with a response note. Rule-based port scan, high-volume, cleartext, and legacy-port indicators are explicitly heuristic and do not establish malicious intent. Scores are normalized against the current capture; they are not calibrated probabilities.

`backend/app/geoip.py` performs offline IPv4 classification for RFC1918, loopback, link-local, and multicast addresses and tags a small embedded list of well-known Google DNS, Cloudflare, AWS, Twitter/X, Akamai, and Fastly networks. Unknown public addresses use a `Public WAN` fallback. This is subnet/organization tagging, not country-level geolocation or a live reputation feed. Enriched endpoint metadata is included in packet, flow, summary, and security responses.

`backend/app/dns_inspector.py` reads the existing packet records' DNS application label, port 53 metadata, and extracted `host` query name. It groups queries by domain, calculates Shannon entropy on the core domain label, and reports DGA candidates, selected suspicious TLDs, and known dynamic DNS provider suffixes. These transparent heuristics support review and are not a reputation verdict; query type defaults to `A` when the parser does not expose it.

`backend/app/ai_copilot.py` builds bounded structured telemetry from the stored analysis and can use Google Gemini, Groq, or OpenAI when a provider key is configured. Without a key, or when a provider request fails, it returns a deterministic offline incident narrative and capture-grounded answers. The Copilot never sends raw PCAP bytes; cloud requests include only summary statistics, protocol counts, selected endpoint metadata, flow anomalies, security indicators, and DNS findings. Set one or more of `GEMINI_API_KEY`, `GROQ_API_KEY`, or `OPENAI_API_KEY` in the backend process environment to enable cloud providers; `provider: "auto"` selects the first configured provider (Gemini, then Groq, then OpenAI), and `provider: "offline"` forces local analysis.

## Tech Stack

- C++17, CMake
- Python, FastAPI, Uvicorn
- Static HTML, CSS, and JavaScript (no frontend framework or package install)
- Docker Compose for a single-container deployment

## Running Locally

Prerequisites: CMake, a C++17 compiler, and Python 3.10 or newer.

Build the analyzer from the repository root:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target dpi_web_analyzer
```

Create a virtual environment, install `backend/requirements.txt`, then start the service from the `backend/` directory. Set `ANALYZER_PATH` to the built executable if it is not at a default build path. For example, in PowerShell with MinGW:

```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
$env:ANALYZER_PATH = (Resolve-Path .\build\dpi_web_analyzer.exe).Path
cd backend
..\.venv\Scripts\python.exe -m app.run
```

Open `https://dpa-backend.onrender.com/`. The server reads `HOST` (default `0.0.0.0`) and `PORT` (default `8000`). Upload `test_dpi.pcap` to explore the sample capture.

## Docker

Docker builds the C++ adapter in a separate stage and serves the frontend and API from one container. Run from the repository root:

```sh
docker compose up --build
```

The service listens on port 8000 by default. `PORT`, `MAX_UPLOAD_SIZE`, `ANALYZER_TIMEOUT`, and `MAX_ANALYSES` can be set in the environment. `GET /api/health` is used for the container health check. Docker execution has not been verified in the development environment.

## Testing

Install backend requirements, build the analyzer, then run from the repository root:

```sh
set DPI_ANALYZER=build\dpi_web_analyzer.exe
python -m pytest backend/tests -q
node --check frontend/app.js
```

Set `DPI_ANALYZER` to the platform-specific executable path for the real C++ integration test (PowerShell: `$env:DPI_ANALYZER = (Resolve-Path .\build\dpi_web_analyzer.exe).Path`; POSIX shell: `DPI_ANALYZER="$PWD/build/dpi_web_analyzer"`). Then run `python -m pytest backend/tests -q` and `node --check frontend/app.js` from the repository root.

## API

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Service health |
| POST | `/api/analyses` | Upload a multipart PCAP (`file`) |
| GET | `/api/analyses/{id}` | Summary, flows, and chart data |
| GET | `/api/analyses/{id}/packets` | Paginated packet rows and filters |
| GET | `/api/analyses/{id}/security` | Capture risk score, anomalous flows, heuristic threat indicators, and model metadata |
| GET | `/api/analyses/{id}/dns` | DNS query events, grouped domains, entropy scores, and heuristic domain threat signals |
| POST | `/api/analyses/{id}/ai/summary` | Structured-telemetry SOC incident report; optional JSON body selects `auto`, `offline`, `gemini`, `groq`, or `openai` |
| POST | `/api/analyses/{id}/ai/chat` | Capture-grounded natural-language Q&amp;A; JSON body requires `question`, optional `provider` |
| GET | `/api/analyses/{id}/summary` | Summary charts with offline-enriched top source and destination IPs |
| GET | `/api/analyses/{id}/flows` | Flow rows with source and destination enrichment metadata |
| GET | `/api/analyses/{id}/report` | Executive audit bundle with risk assessment, findings, endpoints, and recommendations |
| GET | `/analysis/{id}` | Analysis dashboard deep link |

Interactive API documentation is available at `/docs`.

## Project Structure

```text
backend/app/       FastAPI routes and environment-configured server entry point
backend/tests/     API, concurrency, security regression, and C++ integration tests
frontend/          Static dashboard
include/, src/     Existing C++ parser and DPI engine
test_dpi.pcap      Sample capture used for integration verification
```

## Limitations

- Classic Ethernet **PCAP is supported**; **PCAPNG is unsupported**.
- **IPv4 is supported**; **IPv6 is currently unsupported**.
- **TCP stream reassembly is not implemented**; TLS SNI and other payload-derived fields require their relevant data in one packet.
- VLAN-tagged traffic and non-Ethernet link types are not supported by the current parser.
- Results are held in process memory and expire on restart or cache eviction.
- IsolationForest scores are relative to one capture, and heuristic indicators can produce false positives; this layer is triage support rather than a calibrated threat classifier.
- Offline IP organization tags cover selected networks only and do not provide authoritative country geolocation, current ASN ownership, or threat reputation.
- PDF export uses the browser's print dialog; choose “Save as PDF” in the browser to create a PDF file.

## Security Considerations

Uploads are size-limited, written to unique temporary files, and removed after analysis. The analyzer runs as an argument-list subprocess without a shell, with a timeout and sanitized errors. Packet-derived text is escaped by the UI. CORS is not enabled because the UI and API use the same origin. Before public deployment, put the service behind authentication and HTTPS and apply resource limits and request quotas; this demo has no user accounts or persistent result store.
