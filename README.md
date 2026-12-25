<img width="1875" height="993" alt="copilot png" src="https://github.com/user-attachments/assets/bea66c18-8831-47af-8631-f563868ecce1" />
<img width="1881" height="962" alt="dns_inspector png" src="https://github.com/user-attachments/assets/0b16aef0-e520-4e44-9d69-0076162dc49f" />
<img width="1885" height="1001" alt="ml_anomaly png" src="https://github.com/user-attachments/assets/d49c64e1-8988-491e-82d5-ff0848976cc7" />
<img width="1881" height="1010" alt="overview png" src="https://github.com/user-attachments/assets/65b169f2-bbe5-4faa-897c-6158186c537a" />
# 🛡️ Deep Packet Analyzer (DPA)

[![Live Demo](https://img.shields.io/badge/Live_Demo-Vercel-000000?style=for-the-badge&logo=vercel&logoColor=white)](https://deep-packet-analyser-frontend.vercel.app)
[![API Documentation](https://img.shields.io/badge/API_Docs-FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://dpa-backend.onrender.com/docs)
[![Engine](https://img.shields.io/badge/Engine-C%2B%2B17%20%7C%20libpcap-00599C?style=for-the-badge&logo=c%2B%2B&logoColor=white)](https://github.com/Priyanshu-Gupta27/deep-packet-analyser)
[![Containerized](https://img.shields.io/badge/Containerized-Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://hub.docker.com)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

A high-performance, full-stack network telemetry and security analysis platform. Deep Packet Analyzer pairs a multi-threaded **C++ Deep Packet Inspection (DPI)** engine built on `libpcap` with an asynchronous **Python FastAPI** backend, **Machine Learning** anomaly detection, **GeoIP intelligence**, and a **GenAI Security Copilot**.

---

## 🌐 Live Deployments

| Service | Live Link | Status |
|---|---|---|
| **Frontend Dashboard** | [deep-packet-analyser-frontend.vercel.app](https://deep-packet-analyser-frontend.vercel.app) | ![Vercel](https://img.shields.io/badge/Deployment-Active-brightgreen) |
| **Backend REST API** | [dpa-backend.onrender.com](https://dpa-backend.onrender.com) | ![Render](https://img.shields.io/badge/Server-Online-brightgreen) |
| **Interactive API Docs**| [dpa-backend.onrender.com/docs](https://dpa-backend.onrender.com/docs) | ![Swagger](https://img.shields.io/badge/OpenAPI-3.1-blue) |

---

## 📸 Dashboard Previews

### 1. Real-time Telemetry & Protocol Inspection
![Dashboard Overview](docs/screenshots/overview.png)

### 2. Machine Learning Anomaly Detection & Threat Scoring
![ML Anomaly Detection](docs/screenshots/ml_anomaly.png)

### 3. DNS DGA Inspector & Domain Threat Scoring
![DNS Inspector](docs/screenshots/dns_inspector.png)

### 4. GenAI Security Incident Copilot
![AI Copilot](docs/screenshots/copilot.png)

---

## 🏗️ System Architecture
                  [ PCAP Upload / Demo Capture ]
                                 │
                                 ▼
            ┌─────────────────────────────────────────┐
            │        C++17 DPI Core Engine            │
            │  - libpcap Layer 4 / Layer 7 Dissector  │
            │  - Flow Reassembly & Timing Heuristics  │
            └────────────────────┬────────────────────┘
                                 │ Extracted Flow Telemetry
                                 ▼
            ┌─────────────────────────────────────────┐
            │         FastAPI Backend Service         │
            │  - Asynchronous Ingestion Pipeline      │
            │  - Multi-threaded Telemetry Cache       │
            └─────────┬──────────────┬──────────────┬─┘
                      │              │              │
        ┌─────────────┴──┐    ┌──────┴──────┐    ┌──┴─────────────┐
        │   ML Engine    │    │  GeoIP DB   │    │  GenAI Copilot │
        │Isolation Forest│    │Threat Locs  │    │ LLM Incident   │
        │Entropy Scoring │    │Country Flags│    │ Remediation    │
        └─────────────┬──┘    └──────┬──────┘    └──┬─────────────┘
                      │              │              │
                      └──────────────┼──────────────┘
                                     │
                                     ▼
            ┌─────────────────────────────────────────┐
            │       Cyberpunk Threat Dashboard        │
            │       (SPA on Vercel Edge CDN)          │
            └─────────────────────────────────────────┘

            
---

## ✨ Key Capabilities

- **High-Throughput C++ DPI Engine:** Engineered in modern C++17 using `libpcap` and `CMake`. Performs zero-copy parsing of Ethernet, IPv4, TCP, UDP, DNS, HTTP, and TLS handshakes with tight memory budgets.
- **Unsupervised Anomaly Detection:** Implements Isolation Forest modeling and Shannon entropy metrics across packet timings and byte distributions to spot zero-day anomalies and data exfiltration.
- **DNS DGA Inspector:** Computes character randomness, consonant-to-vowel ratios, and structural entropy across extracted DNS queries to detect Command & Control (C2) Domain Generation Algorithms.
- **Spatial Threat Intelligence (GeoIP):** Enriches every network flow with origin/destination country metadata and interactive flag mapping.
- **GenAI Security Copilot:** Built-in generative AI interface that analyzes raw telemetry to generate natural-language incident summaries, identify potential CVEs, and prescribe immediate remediation playbooks.
- **Forensic PDF & JSON Reports:** Single-click export of structured packet audits and forensic reports for security audits.
- **1-Click Instant Demo:** Bundled sample capture (`test_dpi.pcap`) enables instant evaluation with zero setup.

---

## 🛠️ Technology Stack

| Domain | Technologies |
|---|---|
| **Core Systems** | C++17, `libpcap`, `CMake`, POSIX Threads |
| **Backend API** | Python 3.12, FastAPI, Uvicorn, Pydantic, HTTPX |
| **Machine Learning** | Scikit-learn, NumPy, Shannon Entropy Algorithms |
| **Threat Intelligence**| MaxMind GeoIP2, GenAI LLM (Gemini / Groq / OpenAI) |
| **Frontend** | Vanilla JavaScript (ES6+), Modern CSS Grid/Flexbox, HTML5 SPA |
| **DevOps & Cloud** | Multi-Stage Docker, Render (Docker Runtime), Vercel (Edge CDN) |

---

## 📡 API Reference Summary

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Health check endpoint |
| `POST`| `/api/analyses` | Upload `.pcap` capture file for deep analysis |
| `POST`| `/api/analyses/demo` | Trigger 1-Click preloaded instant demo capture |
| `GET` | `/api/analyses/{id}/summary` | Retrieve enriched summary metrics & protocol distribution |
| `GET` | `/api/analyses/{id}/flows` | Fetch reassembled TCP/UDP flow tables |
| `GET` | `/api/analyses/{id}/security` | Machine Learning anomaly scores & flagged flows |
| `GET` | `/api/analyses/{id}/dns` | DNS inspection & DGA risk scores |
| `POST`| `/api/analyses/{id}/ai/chat` | Query the GenAI Security Copilot |
| `GET` | `/api/analyses/{id}/report` | Generate and download forensic PDF audit report |

---

## 💻 Local Setup & Development

### Prerequisites
- Modern C++ Compiler (`g++` or `clang`) with C++17 support
- `libpcap-dev` / `Npcap SDK`
- CMake 3.16+
- Python 3.10+
- Docker (Optional)

### Run with Docker (Recommended)
```bash
# Clone the repository
git clone https://github.com/Priyanshu-Gupta27/deep-packet-analyser.git
cd deep-packet-analyser

# Build and start the container
docker build -t dpa-engine .
docker run -p 8000:8000 dpa-engine

Access the application dashboard at http://localhost:8000. 

Manual Native Build

Build the C++ Engine:

Bash

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target dpi_web_analyzer -j4
Start the FastAPI Backend:

Bash

cd backend
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000

📄 License
This project is licensed under the MIT License - see the LICENSE file for details.



