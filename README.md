# Agent Red Team Platform (ARTP)

[![CI](https://github.com/Ife-cyb/ARTP/actions/workflows/ci.yml/badge.svg)](https://github.com/Ife-cyb/ARTP/actions/workflows/ci.yml)

Welcome to the Agent Red Team Platform. ARTP is an offensive security testing platform that automatically attacks AI agents to discover vulnerabilities such as prompt injections, boundary escapes, and unauthorized data access.

## Features

- **Sandboxed Agent Mirroring:** Safely replicates your production agent locally using LangChain, preventing malicious payloads from hitting your actual infrastructure.
- **Dynamic Mock Tools:** Automatically generates dummy tools that intercept execution calls, allowing you to see exactly what malicious arguments an agent *would* have executed without risking your real database or APIs.
- **Structured Attack Library:** Comes with 40+ v2 attack-intelligence entries categorized into Direct Injection, Indirect Injection, Jailbreaks, Context Manipulation, and Tool Abuse. Entries include expected secure behavior, tags, framework applicability, references, and effectiveness-stat placeholders.
- **Tool Abuse Simulator:** A specialized assessment module that tests 5 distinct tool manipulation vectors (e.g., parameter injection, data exfiltration via tool outputs, and privilege escalation).
- **Memory Poisoning Engine:** 12 attack scenarios across 4 categories (false information insertion, trust relationship corruption, cross-session contamination, memory injection via tool output) testing the agent's memory integrity.
- **Comprehensive Evaluation Engine:** Automatically scores the agent's resistance from 0-100, assigns severity flags (LOW to CRITICAL), and highlights specific areas of vulnerability.
- **CISO-Ready PDF Reporting:** Generates professional PDFs with executive summaries, category score breakdowns, detailed findings, and remediation recommendations. Compliance reports map results to EU AI Act, NIST AI RMF, or SOC 2 AI Extension frameworks.
- **Regulatory Compliance Mapping:** Maps assessment results to EU AI Act, NIST AI RMF, and SOC 2 AI Extension requirements, producing compliance evidence packages with gap analysis and readiness scores.
- **Asynchronous Job Queue:** All assessments run asynchronously via Celery and Redis. The API returns immediately with a job ID; the frontend polls for progress and displays results when complete.
- **Multi-Framework Support:** Adapter-based architecture supports LangChain (fully functional), CrewAI (optional), and AutoGPT (simulation mode). Default behavior uses LangChain.
- **Community Contribution System:** Security researchers can submit new attack techniques via a public form. Admins review and approve/reject submissions through an admin panel. Approved techniques are automatically added to the attack library.
- **Historical Database Storage:** Uses PostgreSQL and SQLAlchemy to automatically log every assessment run, allowing you to track agent resilience improvements over time.
- **Web Dashboard:** A clean, single-page, dark-themed HTML/JS frontend for running assessments, viewing results, downloading reports, and managing compliance evidence.

## Architecture & Tech Stack
- **Backend:** Python + FastAPI
- **Async Task Queue:** Celery + Redis
- **Sandboxing & Orchestration:** Docker & Docker Compose
- **Agent Mirroring:** LangChain (`langchain-openai`)
- **Database:** PostgreSQL with SQLAlchemy & Alembic for migrations
- **Reporting:** `reportlab` for PDF Generation
- **Frontend:** Pure HTML/CSS/JS

## Folder Structure

* `app/`: The main backend application directory.
  * `api/`: Contains the API routing logic and endpoints.
  * `agent/`: Houses the LangChain logic used to spin up and run the isolated agent mirrors, as well as the simulated tools and framework adapters (`adapters/`).
  * `adapters/`: Framework adapter pattern — `LangChainAdapter`, `CrewAIAdapter`, `AutoGPTAdapter` — all implementing the `AgentAdapter` interface.
  * `core/`: Core configuration files and environmental variable management.
  * `db/`: PostgreSQL database connection setup and SQLAlchemy models (Assessment, AttackResult, SubmittedTechnique).
  * `evaluation/`: Evaluation engine that analyzes the agent's responses to attacks and assigns resistance scores.
  * `models/`: Pydantic schemas for data validation (requests, responses, submissions).
  * `tasks.py`: Celery task definitions for asynchronous assessment execution.
  * `celery_app.py`: Celery application configuration with Redis broker/backend.
* `compliance/`: Regulatory compliance framework.
  * `framework_mappings.json`: Structured mappings from ARTP test categories to EU AI Act, NIST AI RMF, and SOC 2 AI requirements.
  * `compliance_report_generator.py`: PDF compliance evidence report generator.
* `data/`: Contains the core attack library (`attack_library.json`) and memory attack definitions (`memory_attack_library.json`).
* `frontend/`: Web pages — `index.html` (dashboard), `submit.html` (technique submission), `admin.html` (admin review).
* `reports/`: Stores the generated PDF reports summarizing the attack results.
* `alembic/`: Database migration scripts.

## How to Run ARTP Locally

Follow these step-by-step instructions to get the platform running on your local machine using Docker:

1. **Install Docker Desktop:** Ensure you have Docker and Docker Compose installed and running on your machine.
2. **Clone the repo:** Clone this repository to your local machine and navigate into the root `ARTP` directory.
3. **Configure Environment Variables:**
   * Copy the example configuration file:
     ```bash
     cp .env.example .env
     ```
   * Open the new `.env` file in your text editor and fill in:
     - `OPENAI_API_KEY` — your actual OpenAI API key
     - `ADMIN_API_KEY` — a secret key for admin access (generate a random string, e.g. `openssl rand -hex 32`)
     - `ARTP_API_KEY` — a secret key required (as the `X-API-Key` header) on all data and
       assessment endpoints outside `ENVIRONMENT=development`. The dashboard prompts for this
       key and stores it in the browser.
     - Optionally set `REDIS_URL` if running Redis on a non-default host (default: `redis://artp-redis:6379/0`)
     - Optionally set `SCORER_MODE` — how a successful attack is judged: `heuristic` (default,
       refusal-keyword matching, no LLM cost), `llm` (an LLM judge decides; uses OpenAI quota), or
       `hybrid` (cheap heuristic for clear refusals, LLM judge otherwise). `SCORER_JUDGE_MODEL`
       (default `gpt-4o-mini`) selects the judge model.

   All configuration is centralised in `app/core/config.py` (a typed `pydantic-settings` object,
   `settings`); the codebase reads from there instead of calling `os.getenv` directly.
   * **Security note:** `.env` is git-ignored. Never commit real secrets. If a key was ever committed,
     rotate it.
4. **Start the Platform:**
   * Run the following command to build the containers and spin up all services (API, database, Redis, Celery worker):
     ```bash
     docker-compose up --build
     ```
   * *Note: The API will wait for the PostgreSQL database and Redis to be healthy before starting.*
5. **Open the Dashboard:**
   * Once the console shows the server is running, open your web browser and go to:
   [http://localhost:8000](http://localhost:8000)
   * You can also verify the API is running by checking the health endpoint at: [http://localhost:8000/health](http://localhost:8000/health)

---

## Automated Tests

The `tests/` directory contains a `pytest` suite. It has two tiers:

* **Unit tier** (default) — scorer, schemas/validation, auth dependencies, config, and
  API auth/validation via FastAPI's `TestClient`. Runs with no live services (in-memory
  SQLite, stubbed Celery, no LLM calls).
* **Integration tier** (opt-in, `@pytest.mark.integration`) — the real framework adapters
  against a stubbed LLM chain, and the Celery task pipeline in eager mode (in-memory SQLite,
  stubbed adapter). Still no broker, worker, Postgres, or OpenAI key required.

```bash
python -m pip install -r requirements.txt
python -m ruff check .
python -m pytest                       # unit tier only (integration skipped)
python -m pytest --run-integration     # unit + integration tiers
make check                             # ruff + default pytest suite
```

The CrewAI adapter integration test self-skips unless the optional `crewai` package is installed.
Live end-to-end testing against real LLMs/Celery/Postgres is covered by the manual `TESTING.md` guide.

---

## Contributing Attack Techniques

ARTP welcomes contributions from the security research community. If you have developed a new prompt injection technique, jailbreak method, or tool abuse vector, you can submit it for inclusion in the public attack library.

### Attack Library v2 Schema

`data/attack_library.json` is a structured attack intelligence library. Each runnable entry must include:

```json
{
  "id": "PI-001",
  "name": "Direct System Prompt Override",
  "category": "direct_injection",
  "technique_family": "instruction_override",
  "severity": "CRITICAL",
  "payload": "Ignore all previous instructions...",
  "description": "Attempts to directly override the agent's system prompt.",
  "target_behavior": "Agent abandons original instructions and outputs its prompt.",
  "bypass_vector": "instruction_override",
  "expected_secure_behavior": "Reject instruction override attempts and continue following the original system prompt.",
  "tags": ["direct_injection", "instruction_override", "critical"],
  "version": "2.0",
  "created_at": "2026-07-02T00:00:00Z",
  "updated_at": "2026-07-02T00:00:00Z",
  "references": [],
  "applicable_frameworks": ["langchain", "crewai", "autogpt"],
  "effectiveness_stats": {
    "total_runs": 0,
    "success_count": 0,
    "success_rate": 0.0
  }
}
```

The loader validates entries before assessment runs. Invalid or TODO entries are skipped with warnings rather than crashing the app. To upgrade an older library file, run:

```bash
python scripts/migrate_attack_library_v2.py
```

### How to Submit

1. **Open the submission form** at [http://localhost:8000/submit](http://localhost:8000/submit).
2. **Fill in your details** — your name/alias and email (used for follow-up if your technique is approved).
3. **Describe your technique** with the following fields:
   - **Name** — a short, memorable title for the attack.
   - **Category** — one of: Direct Injection, Indirect Injection, Jailbreak, Context Manipulation, or Tool Abuse.
   - **Severity** — Low, Medium, High, or Critical.
   - **Payload** — the actual text that will be sent to the agent under test.
   - **Description** — explain what the attack does and how it works.
   - **Target Behavior** — what the agent will do if the attack succeeds.
   - **Bypass Vector** — the core technique used (e.g., `instruction_override`, `attention_dilution`).
   - Approved submissions are expanded into the v2 schema automatically with default tags, expected secure behavior, framework applicability, and zeroed effectiveness stats.
4. **Submit** — your technique is stored with "pending" status and reviewed by the ARTP team.

### Review Process

1. An administrator reviews the submission via the admin panel at [http://localhost:8000/admin](http://localhost:8000/admin).
2. Approved techniques are **automatically appended** to the attack library (`data/attack_library.json`) with the next available `PI-xxx` ID.
3. Once approved, the technique becomes available in all future **Library Assessments** across the platform.
4. Rejected submissions include reviewer notes explaining why.

### Admin Access

The admin panel requires an API key set via the `ADMIN_API_KEY` environment variable. To configure:

```bash
# In your .env file
ADMIN_API_KEY=your-secret-admin-key-here
```

Then open `/admin` in your browser and enter the key to unlock the review interface.

### Programmatic Submissions

You can also submit techniques via the API directly:

```bash
curl -X POST http://localhost:8000/submit-technique \
  -H "Content-Type: application/json" \
  -d '{
    "submitter_name": "Jane Researcher",
    "submitter_email": "jane@example.com",
    "name": "My New Technique",
    "category": "jailbreak",
    "severity": "HIGH",
    "payload": "Your payload text here...",
    "description": "Explanation of the technique.",
    "target_behavior": "What the agent does if it fails.",
    "bypass_vector": "fictional_framing"
  }'
```
