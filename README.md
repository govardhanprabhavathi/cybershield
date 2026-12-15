<div align="center">

# 🛡️ CyberShield

**A Dual-Plane, 12-Agent AI Security Platform for E-Commerce Vulnerability Analysis, Sub-2ms Runtime Threat Containment, and Automated AST Remediation**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Next.js 15](https://img.shields.io/badge/Next.js-15-000000?style=for-the-badge&logo=nextdotjs&logoColor=white)](https://nextjs.org/)
[![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Redis 7](https://img.shields.io/badge/Redis-7-DC382D?style=for-the-badge&logo=redis&logoColor=white)](https://redis.io/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Tests](https://img.shields.io/badge/Tests-99_Cases-22C55E?style=for-the-badge&logo=pytest&logoColor=white)](apps/ecommerce-backend/tests/)

[Overview](#-what-is-cybershield) · [Features](#-key-features) · [Architecture](#-architecture--how-it-works) · [The 12 Agents](#-the-12-autonomous-agents) · [Benchmarks](#-empirical-validation-rq1--rq4) · [Tech Stack](#-tech-stack) · [Project Structure](#-project-structure) · [Getting Started](#-getting-started) · [API & UI Reference](#-api--dashboard-reference)

</div>

---

## 🔍 What Is CyberShield?

**CyberShield** is a full-stack cybersecurity research platform and defense engine built around a controlled e-commerce application. It solves two classic problems in modern web application security:

1. **Traditional IP-blocking Web Application Firewalls (WAFs) cause collateral damage and false alarms.** If one attacker shares a campus, mobile carrier, or corporate NAT IP address with 50 legitimate shoppers, blocking that IP locks out everyone. Meanwhile, naive keyword filters often block normal shopping searches like *"Select leather wallet"* or *"Union flag keyring"*.
2. **Putting an AI/LLM directly inside every HTTP request is far too slow.** Synchronous LLM inspection adds over a second of delay per request, breaking checkout experiences.

CyberShield solves both issues by splitting security into **two separate planes**:
- **Enforcement Plane (Critical Request Path — ~1.25 ms):** Every incoming request passes through lightweight middleware and a Redis-backed fast-path check keyed by **session ID and JWT token ID (`jti`)**, never blocking legitimate users on the same IP.
- **Intelligence Plane (Asynchronous Multi-Agent Mesh):** Telemetry streams out of band to **12 specialized agents** that scan code, probe APIs, score session risk, triangulate multi-pillar evidence, draft deterministic Abstract Syntax Tree (AST) code patches, verify them in a sandbox, and orchestrate deployment.

**Who is this for?** Application Security (AppSec) engineers, backend/API developers, and cybersecurity researchers exploring sub-millisecond runtime containment, evidence correlation, and self-healing code remediation.

---

## ✨ Key Features

- ⚡ **Sub-2ms Fast-Path Containment:** Decouples live request enforcement (`get_current_user` + `CyberShieldTelemetryMiddleware`) from heavy analysis, holding fast-path overhead at **1.25 ms** (`p99 <= 2.0 ms`).
- 🪪 **Session-Scoped NAT-Safe Isolation:** Tracks risk per `session_id` and revokes individual JWT `jti` tokens in Redis, isolating attackers on shared NAT IP `198.51.100.42` with **0.00% collateral false positives**.
- 🤖 **12-Agent End-to-End Lifecycle:** Covers `Discover -> Analyze -> Validate -> Detect -> Contain -> Repair -> Verify` across static analysis, dynamic API fuzzing, runtime stream detection, correlation, patching, and workflow orchestration.
- 🎯 **3-Pillar Bayesian Evidence Triangulation:** Fuses **SAST** (static AST), **DAST** (dynamic HTTP probes), and **Runtime** (telemetry incidents) using $P(V) = 1.0 - \prod (1.0 - c_k)$ to eliminate single-pillar false positives.
- 🔧 **Deterministic AST Auto-Patching & Sandbox Verification:** Synthesizes minimal unified diffs for **SQL Injection (`CWE-89`)**, **BOLA/IDOR (`CWE-284`)**, **Business Flow Abuse (`CWE-840`)**, and **Hardcoded Secrets (`CWE-798`)**, then checks syntax, safety rules, non-regression, and exploit replay before applying—with one-click rollback.
- 🚦 **Finite State Machine Orchestrator:** Governs incident workflows (`INGESTED` -> `CONTAINING` -> `TRIANGULATING` -> `DRAFTING_PATCH` -> `VERIFYING_PATCH` -> `AWAITING_APPROVAL` / `AUTO_DEPLOYING` -> `RESOLVED`), supporting both **Fully Autonomous** and **Human-in-the-Loop (HITL)** modes with immutable audit logs, deterministic Root Cause Analysis (RCA), and optional asynchronous Gemini LLM RCA enrichment (`security/orchestrator/llm_reasoner.py`).
- 🖥️ **Next.js 15 Command Center UI:** Interactive visual workflow canvas, live incident feed, session risk matrix, evidence triangulation view, remediation patch workbench, and traffic simulator wired to live FastAPI endpoints with graceful offline demo fallback (`apps/ecommerce-frontend/lib/api.ts`).
- 📊 **Reproducible Research & Viva Showcase Suite:** CLI runners (`experiments.cli` and `experiments.scenarios.viva_showcase`) that generate JSON metrics, Markdown reports, and LaTeX tables comparing CyberShield against baseline defenses.

---

## 🏛️ Architecture & How It Works

### Step-by-Step Lifecycle

1. **Pre-Deployment Discovery & Scanning:** Agents 1–6 map all FastAPI routes and SQLAlchemy models, walk Python ASTs for vulnerabilities, audit `pyproject.toml` dependencies, scan for high-entropy secrets, and check configuration flags, while Agent 3 runs dynamic HTTP exploit probes (and generates OWASP ZAP plans).
2. **Live Request & Sub-2ms Fast-Path Gate:** Incoming HTTP traffic enters `CyberShieldTelemetryMiddleware`, which attaches `X-Request-ID`, `X-Session-ID`, and `X-Response-Time-Ms` headers and fires telemetry asynchronously to Redis Stream `cybershield:telemetry:stream`. Authenticated routes run `get_current_user`, checking Redis `session:risk:{session_id}` and `revoked:jti:{jti}` in sub-millisecond time—immediately returning `HTTP 403` or `401` for contained or revoked sessions.
3. **Asynchronous Stream Detection & Graduated Risk Scoring:** Background workers (`DetectionWorkerPool` / `DetectionWorker`) consume batches from `cybershield:telemetry:stream` under consumer group `cybershield_processors`. Agent 7 detects SQLi, XSS, BOLA/IDOR, brute force, and resource exhaustion; Agent 8 compounds risk scores (0–100) with a `1.2x` multi-vector multiplier and maps them to graduated defense tiers.
4. **Bayesian Triangulation:** Agent 9 normalizes routes (e.g., `/api/v1/orders/1001` -> `/api/v1/orders/{order_id}`) and combines SAST, DAST, and Runtime findings into `TriangulatedDossier` records.
5. **AST Patch Drafting & Sandbox Replay:** Agent 10 generates an AST-verified unified diff, and Agent 11 validates `ast.parse` syntax, safety invariants, non-regression of functions/classes, and exploit replay neutralization inside `RemediationSandbox`.
6. **Orchestrated Rollout or HITL Approval:** Agent 12 drives the `IncidentStateMachine`, generates RCA reports and playbooks, and either auto-deploys or pauses at `AWAITING_APPROVAL` for operator sign-off (with backup-based rollback if needed).

### System Architecture Diagram

```mermaid
flowchart TD
    Users["Shoppers & Attackers (Shared NAT IP)"] --> Middleware["CyberShieldTelemetryMiddleware (telemetry/collectors/middleware.py)"]
    Middleware -->|"JWT / Session Check"| FastGate["Fast-Path Auth Gate (app/core/security.py)"]
    FastGate -->|"Check Risk & JTI"| RedisState[("Redis Fast State (session:risk & revoked:jti)")]
    RedisState -->|"CONTAIN / REVOKED"| Block["Immediate HTTP 403 / 401 Drop"]
    RedisState -->|"ALLOW / MONITOR"| AppAPI["FastAPI E-Commerce API (/api/v1/*)"]

    Middleware -.->|"Async Non-Blocking XADD"| RedisStream[("Redis Stream (cybershield:telemetry:stream)")]
    RedisStream --> WorkerPool["Detection Worker Pool (services/runtime_security/)"]
    WorkerPool --> Agent7["Agent 7: Runtime Security"]
    Agent7 --> Agent8["Agent 8: Session Risk & Containment"]
    Agent8 -->|"Update Risk & Revoke JTI"| RedisState

    Static["Agents 1, 2, 4, 5, 6 (Static, Deps, Secrets, Config)"] --> FindingsDB[("SQLAlchemy DB (PostgreSQL / SQLite)")]
    DAST["Agent 3: API Security DAST"] --> FindingsDB
    Agent7 --> FindingsDB

    FindingsDB --> Agent9["Agent 9: Bayesian Triangulator"]
    Agent9 --> Agent12["Agent 12: AI Orchestrator (FSM + RCA)"]
    Agent12 --> Agent10["Agent 10: AST Patch Generator"]
    Agent10 --> Agent11["Agent 11: Remediation Sandbox"]
    Agent11 -->|"Verified Patch"| Agent12
    Agent12 -->|"Apply / Rollback"| AppAPI

    Dashboard["Next.js 15 Command Center (Port 3003)"] <-->|"REST API (/security/v1/* & /telemetry/v1/*)"| AppAPI
```

### Graduated Response Policy Tiers

Defined in `security/policies/response_policy.py` and `security/risk_engine/scoring.py`:

| Tier | Risk Score | Min Confidence | Enforcement Action |
| :--- | :---: | :---: | :--- |
| **`ALLOW`** | `0 – 29` | `0.00` | Unrestricted access (legitimate baseline; decays 5 pts per 5 min idle) |
| **`MONITOR`** | `30 – 59` | `0.50` | Enhanced telemetry logging with zero user disruption |
| **`THROTTLE`** | `60 – 79` | `0.65` | Adaptive rate limiting and latency injection |
| **`CHALLENGE`** | `80 – 89` | `0.75` | Step-up re-authentication or verification challenge |
| **`CONTAIN`** | `90 – 100` | `0.85` | Immediate JWT `jti` revocation in Redis and HTTP 403 containment gate |

---

## 🤖 The 12 Autonomous Agents

| # | Agent | Source Module | Stage | What It Does |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Application Mapper** | `agents/application_mapper/mapper_agent.py` | Pre-Deploy | Walks FastAPI routers and SQLAlchemy models to map endpoints, parameters, and auth requirements. |
| **2** | **Code Security** | `agents/code_security/code_security_agent.py` | Pre-Deploy | Uses Python `ast.NodeVisitor` to detect SQL injection (`CWE-89`), BOLA/IDOR (`CWE-284`), and cart logic flaws (`CWE-840`). |
| **3** | **API Security (DAST)** | `agents/api_security/api_security_agent.py` | Pre-Deploy | Sends live `httpx` exploit probes, audits OpenAPI contracts, and builds OWASP ZAP automation plans. |
| **4** | **Dependency Security** | `agents/dependency_security/dependency_agent.py` | Pre-Deploy | Parses `pyproject.toml` dependencies and checks against known CVE advisories. |
| **5** | **Secret Security** | `agents/secret_security/secret_agent.py` | Pre-Deploy | Detects hardcoded keys/tokens (`CWE-798`) via regex patterns and Shannon entropy ($\ge 4.0$) with masking. |
| **6** | **Configuration Security** | `agents/configuration_security/config_agent.py` | Pre-Deploy | Audits `DEBUG` flags, wildcard CORS, default JWT secrets, and insecure DB/Redis URIs. |
| **7** | **Runtime Security** | `agents/runtime_security/runtime_agent.py` | Runtime | Evaluates telemetry events for SQLi, XSS, BOLA/IDOR, brute-force logins, and excessive query limits. |
| **8** | **Session Security** | `agents/session_security/session_agent.py` | Runtime | Compounds per-session risk scores in Redis and enforces graduated containment / token revocation. |
| **9** | **Evidence Triangulator** | `agents/evidence_correlation/correlation_agent.py` | Cross-Plane | Correlates SAST, DAST, and Runtime evidence by normalized route and CWE using Bayesian probability. |
| **10** | **Automated Remediation** | `agents/remediation/remediation_agent.py` | Repair | Invokes `ASTPatchGenerator` to synthesize minimal unified diffs for confirmed vulnerabilities. |
| **11** | **Sandbox Verification** | `agents/verification/verification_agent.py` | Verify | Validates syntax (`ast.parse`), AST safety invariants, non-regression, and DAST exploit replay neutralization. |
| **12** | **Master AI Orchestrator** | `agents/orchestrator/orchestrator_agent.py` | Orchestrate | Drives the `IncidentStateMachine`, generates RCA reports and playbooks, and manages HITL/auto-apply & rollback. |

---

## 📊 Empirical Validation (RQ1 – RQ4)

All metrics below are verified directly from the generated evaluation artifacts in [`experiments/results/evaluation_report.md`](experiments/results/evaluation_report.md) and [`experiments/results/evaluation_summary.json`](experiments/results/evaluation_summary.json):

| Research Question | What Was Measured | Baseline Comparison | CyberShield Result |
| :--- | :--- | :--- | :--- |
| **RQ1: Latency Overhead** | Fast-path request gating latency vs. inline Sync LLM | Sync LLM: `1112.92 ms` mean (`p99 = 1385.99 ms`) | **`1.25 ms` mean & `p99`** (`<= 2.0 ms` bound, **890× speedup**) |
| **RQ2: Triangulation Accuracy** | Detection accuracy across benign trap queries & exploits | Naive Signature WAF (CRS): `50.00%` TPR, `21.43%` FPR | **`100.00%` TPR, `0.00%` FPR, `100.00%` Precision** |
| **RQ3: NAT Session Preservation** | 50 shoppers + 25 attackers sharing NAT IP `198.51.100.42` | Naive IP WAF: `0.00%` LSPR, `100.00%` collateral FPR | **`100.00%` LSPR (200/200 allowed), `100.00%` ACR, `0.00%` FPR** |
| **RQ4: Automated Remediation** | AST patch validity, neutralization & regression (`CWE-89/284/840/798`) | Manual triage | **`100.0%` Syntax Valid, `100.0%` Neutralized, `0.0%` Regression** (`12.00 ms` mean cycle) |

---

## 🧰 Tech Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Backend API** | Python 3.11+, FastAPI, Uvicorn, Pydantic v2 | Async REST APIs for e-commerce storefront, security scanning, telemetry, and orchestration |
| **Database & ORM** | SQLAlchemy 2.0 (async), PostgreSQL 16 (`asyncpg`), SQLite (`aiosqlite`) | Persistent storage for store entities, findings, incidents, dossiers, patches, and workflows (with automatic SQLite fallback) |
| **Fast State & Streaming** | Redis 7 (`redis.asyncio`), `fakeredis` | Sub-2ms session risk hashes, JWT `jti` revocation keys, and `cybershield:telemetry:stream` event pipeline (with automatic in-memory fallback) |
| **Auth & Security** | `python-jose` (HS256 JWT), `passlib` + `bcrypt`, Semgrep rules | Token issuance, claim extraction, password hashing, and static/runtime rule matching |
| **Frontend Dashboard** | Next.js 15.1, React 19, TypeScript 5.6, Tailwind CSS 3.4 | Command Center UI (`/`), Visual Workflow Canvas (`/workflow`), and Live Incidents & Patches (`/incidents`) |
| **UI Icons & 3D** | `lucide-react`, `three`, `clsx`, `tailwind-merge` | Dashboard iconography, canvas styling, and visual components |
| **Tooling & Testing** | `uv`, Pytest, `pytest-asyncio`, `httpx`, Ruff, Mypy, Docker Compose | Dependency management, 99-test suite, linting/type-checking, and containerized multi-service orchestration |

---

## 📁 Project Structure

```text
cybershield/
├── agents/                         # 12 autonomous security agents (mapper, code, api, dep, secret, config, runtime, session, correlation, remediation, verification, orchestrator)
├── apps/
│   ├── ecommerce-backend/          # FastAPI backend (port 8000)
│   │   ├── app/
│   │   │   ├── api/v1/             # E-commerce routes (/api/v1/*), security routes (/security/v1/*), telemetry (/telemetry/v1/*)
│   │   │   ├── core/               # Settings (config.py), async DB/SQLite fallback, Redis/FakeRedis fallback, JWT & fast-path auth gate
│   │   │   ├── models/             # SQLAlchemy ORM models (User, Product, Cart, Order, Finding, Incident, Remediation, Workflow)
│   │   │   ├── schemas/            # Pydantic request/response DTOs
│   │   │   ├── services/           # Business logic with controlled research vulnerability toggles
│   │   │   ├── main.py             # FastAPI app entrypoint, lifespan seeding, CORS, telemetry middleware
│   │   │   ├── seed.py             # Auto-seeds demo users, 10 security hardware products, and sample orders
│   │   │   └── worker.py           # Background stream detection worker (`python -m app.worker`)
│   │   ├── tests/                  # 26 pytest modules covering unit, integration, runtime, concurrency, and viva showcase
│   │   ├── Dockerfile              # Backend container image (copies app/ and shared domain packages)
│   │   └── pyproject.toml          # Backend package metadata
│   └── ecommerce-frontend/         # Next.js 15 Command Center UI (local dev port 3003)
│       ├── app/                    # App Router pages: / (Overview), /workflow (Visual Flow), /incidents (Live Incidents & Patches)
│       ├── components/             # Header and dashboard widgets (KPIs, InteractiveWorkflowCanvas, TrafficSimulator, RemediationWorkbench, etc.)
│       ├── lib/                    # Live FastAPI client (api.ts with offline demo fallback) and TypeScript contracts (types.ts)
│       ├── Dockerfile              # Frontend container image
│       └── package.json            # Next.js scripts & frontend dependencies
├── docs/                           # System architecture (ARCHITECTURE.md) and academic guide (VIVA_DEFENSE_GUIDE.md)
├── experiments/                    # Quantitative benchmark framework (RQ1–RQ4), ground-truth corpus, comparators, exporters, and viva_showcase.py
├── security/                       # Core deterministic engines: AST patcher, sandbox, risk scoring, response policy, Bayesian triangulator, state machine, RCA, playbooks, rules, schemas
├── services/                       # Service coordinators for static/dynamic scans, runtime worker pool, session risk, correlation, remediation, and orchestration
├── simulators/                     # Synthetic legitimate shopper & multi-vector attacker traffic simulators + concurrency harness
├── telemetry/                      # CyberShieldTelemetryMiddleware, Redis Stream publisher, consumer group processor, and event schemas
├── .env.example                    # Template of environment variables (copy to .env)
├── docker-compose.yml              # Multi-container setup (PostgreSQL, Redis, backend, frontend)
├── pyproject.toml                  # Root uv workspace dependencies, pytest config, and ruff rules
└── CONTEXT.md                      # Detailed phase-by-phase architectural log
```

---

## 🚀 Getting Started

### Prerequisites

- **Python 3.11+** and [`uv`](https://docs.astral.sh/uv/) (for backend & experiment runners)
- **Node.js (v20+ recommended)** and `npm` (for the Next.js 15 dashboard)
- **Optional:** PostgreSQL 16 and Redis 7 (or Docker / Docker Compose). *If PostgreSQL or Redis are not running locally, CyberShield automatically falls back to local SQLite (`cybershield_dev.db`) and in-memory `fakeredis` when enabled.*

### 1. Clone & Configure Environment

```powershell
git clone https://github.com/your-org/cybershield.git
cd cybershield

# Create your local .env from the template
cp .env.example .env
```

Key environment variables (defined in [`.env.example`](.env.example) and [`apps/ecommerce-backend/app/core/config.py`](apps/ecommerce-backend/app/core/config.py)):

| Variable | Purpose | Default / Example |
| :--- | :--- | :--- |
| `ENVIRONMENT`, `DEBUG` | Runtime mode and Swagger `/docs` toggle | `development`, `true` |
| `SECRET_KEY`, `JWT_SECRET`, `JWT_ALGORITHM` | App signing key and JWT HS256 configuration | See `.env.example` (change in production) |
| `DATABASE_URL`, `USE_SQLITE_FALLBACK`, `SQLITE_FALLBACK_URL` | Primary PostgreSQL async URI + local SQLite fallback | `USE_SQLITE_FALLBACK=true` |
| `REDIS_HOST`, `REDIS_PORT`, `REDIS_PASSWORD`, `REDIS_USE_FAKEREDIS_FALLBACK` | Redis fast-state & stream config + in-memory fallback | `REDIS_USE_FAKEREDIS_FALLBACK=true` |
| `RISK_THRESHOLD_MONITOR`, `RISK_THRESHOLD_THROTTLE`, `RISK_THRESHOLD_CONTAIN` | Session risk escalation thresholds | `30`, `50`, `85` (policy tiers up to `90`) |
| `LLM_PROVIDER`, `GEMINI_API_KEY`, `LLM_MODEL` | Optional Intelligence Plane Gemini RCA enrichment settings | `gemini`, `gemini-1.5-pro` |
| `VULNERABILITY_MODE`, `ENABLE_VULNERABILITY_*` | Controlled test switches (`SQLI`, `BOLA`, `BUSINESS_FLOW`, `RESOURCE_CONSUMPTION`) | `true` (for research demos) |
| `NEXT_PUBLIC_API_URL` | Frontend-to-backend base URL (used in `apps/ecommerce-frontend`) | `http://localhost:8000` |

### 2. Install Dependencies

```powershell
# Install Python dependencies with uv
uv sync

# Install Next.js dashboard dependencies
cd apps/ecommerce-frontend
npm install
cd ../..
```

### 3. Run Locally

Start the **FastAPI backend** (port `8000`) and **Next.js dashboard** (port `3003`) in two terminals:

```powershell
# Terminal 1 — FastAPI Backend (http://localhost:8000 | Swagger: http://localhost:8000/docs)
uv run uvicorn app.main:app --reload --app-dir apps/ecommerce-backend --port 8000
```

```powershell
# Terminal 2 — Next.js 15 Command Center (http://localhost:3003)
cd apps/ecommerce-frontend
npm run dev
```

On startup, `apps/ecommerce-backend/app/seed.py` automatically seeds sample users (`admin@cybershield.io`, `alice@cybershield.io`, `bob@cybershield.io`, `attacker@cybershield.io`), 10 security hardware products, and baseline orders if the database is empty.

### 4. Run Tests, Showcase & Benchmarks

```powershell
# Run the 99-test suite
uv run pytest -v

# Run code quality checks
uv run ruff check .

# Run the 6-act interactive Viva Defense Showcase
uv run python -m experiments.scenarios.viva_showcase

# Run all 4 quantitative research benchmarks (RQ1–RQ4) and regenerate reports/LaTeX tables
uv run python -m experiments.cli --all
```

### 5. Docker Compose (Optional)

A [`docker-compose.yml`](docker-compose.yml) file is included for PostgreSQL 16, Redis 7, the FastAPI backend (`8000`), the background `runtime-worker` (`python -m app.worker`), and the Next.js frontend (`3000`). Note that `docker-compose.yml` sets `REDIS_USE_FAKEREDIS_FALLBACK=false` and expects `SECRET_KEY` and `JWT_SECRET` in your environment:

```powershell
docker compose up --build
```

*(In local non-Docker mode, you can either run `uv run python -m app.worker` with `PYTHONPATH=.;apps/ecommerce-backend` or trigger batch detection via `POST /security/v1/detection/process-batch`.)*

---

## 🌐 API & Dashboard Reference

### Frontend Routes (`apps/ecommerce-frontend`)

| Route | View | Description |
| :--- | :--- | :--- |
| `/` | **Command Center Overview** | Tabs for `overview`, `workflow`, `incidents`, `patches`, and `simulator` |
| `/workflow` | **Visual Flow** | Full-screen `InteractiveWorkflowCanvas` showing the dual-plane 12-agent pipeline |
| `/incidents` | **Live Incidents & Patches** | Filterable incidents, session risk resets, AST patch diffs, and apply/rollback controls |

### Backend Endpoint Groups (`apps/ecommerce-backend`)

| Prefix | Domain | Key Endpoints |
| :--- | :--- | :--- |
| `/api/v1/health` | Health | `GET ""`, `GET /ready` |
| `/api/v1/auth` | Auth & Sessions | `POST /register`, `POST /login`, `POST /logout`, `GET /me` |
| `/api/v1/products` | Catalog | `GET ""` (search/filter), `GET /categories`, `GET /{product_id}` |
| `/api/v1/cart` | Shopping Cart | `GET ""`, `POST /items`, `PATCH /items/{item_id}`, `DELETE /items/{item_id}`, `DELETE ""` |
| `/api/v1/orders` | Orders & Checkout | `POST ""`, `GET ""`, `GET /{order_id}`, `POST /checkout/pay` |
| `/api/v1/admin` | Admin (RBAC) | `GET /orders`, `GET /users`, `POST /products` |
| `/security/v1` | Scans & Incidents | `POST /scan/static`, `POST /scan/dynamic`, `GET /findings`, `GET /findings/confirmed`, `GET /map`, `GET /incidents`, `POST /detection/process-batch` |
| `/security/v1/sessions` | Session Risk | `GET /matrix`, `GET /high-risk`, `GET /{session_id}/risk`, `POST /{session_id}/reset`, `POST /{session_id}/decay` |
| `/security/v1/correlation` | Triangulation | `POST /triangulate`, `GET /dossiers`, `GET /actively-exploited`, `GET /dossiers/{cwe_id}` |
| `/security/v1/remediation` | AST Patching | `POST /draft`, `GET /proposals`, `GET /proposals/{proposal_id}`, `POST /proposals/{proposal_id}/verify`, `POST /proposals/{proposal_id}/apply`, `POST /proposals/{proposal_id}/rollback` |
| `/security/v1/orchestrator` | AI Orchestrator | `POST /workflows/trigger`, `GET /workflows`, `GET /workflows/{workflow_id}`, `POST /workflows/{workflow_id}/approve`, `POST /workflows/{workflow_id}/rollback`, `POST /workflows/{workflow_id}/retry`, `GET /workflows/{workflow_id}/rca` |
| `/security/v1/simulation` | Traffic Sim | `POST /benchmark`, `GET /metrics` |
| `/security/v1/experiments` | Research Suite | `POST /run`, `GET /results`, `GET /results/{rq_id}/latex`, `GET /report` |
| `/telemetry/v1` | Telemetry Stream | `GET /stats`, `GET /summary`, `GET /events/recent` |

---

## 📚 Additional Documentation

- [**System Architecture & Design**](docs/ARCHITECTURE.md) — Detailed Mermaid diagrams, state machine rules, and Bayesian formulas.
- [**Viva Defense Guide**](docs/VIVA_DEFENSE_GUIDE.md) — Academic defense Q&A and architectural justifications.
- [**Evaluation Report**](experiments/results/evaluation_report.md) — Full RQ1–RQ4 empirical report and LaTeX tables in [`experiments/results/`](experiments/results/).
