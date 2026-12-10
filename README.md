# CodeGuard

CodeGuard is an AI-assisted application security platform. It scans a repository for vulnerabilities, researches remediation guidance, proposes a patch, and checks that patch against security and regression tests inside an isolated Docker sandbox.

Every change stays a proposal. The original repository is never modified, and nothing is merged or deployed automatically.

Final-year graduation project, Faculty of Science (Computer Science), Cairo University.

## What it does

1. Ingest a repository from a ZIP upload or a public HTTPS Git URL.
2. Run a baseline test pass, then a Semgrep scan.
3. Analyze and rank the findings with an LLM agent.
4. Retrieve remediation guidance from a Qdrant security knowledge base (RAG).
5. Generate a patch and apply it to a temporary copy of the code.
6. Re-run security and regression tests in a locked-down container.
7. Evaluate the result, retry the repair up to `max_retries` (default 2), and write a report that separates verified, failed and unverified outcomes.

## Workflow

Orchestration is a LangGraph state machine (`backend/app/core/langgraph/graph.py`):

```text
receive_repository
  -> inspect_repository
  -> baseline_tests
  -> security_scan
  -> security_analysis
  -> research
  -> repair
  -> testing
  -> evaluate_results
       |-- verified -------------> generate_report
       |-- retry (max_retries) --> analyze_failure -> repair
```

Shared state (`backend/app/core/langgraph/state.py`) carries artifact paths and structured results only. Source trees stay on disk, not in the graph state.

## Agents and tools

| Component | Responsibility |
|---|---|
| `Orchestrator` | Builds node operations, compiles the workflow, runs it, assembles the report |
| `SecurityAgent` | Turns Semgrep output into ranked, explained vulnerabilities |
| `ResearchAgent` | Pulls remediation guidance from the RAG knowledge base |
| `RepairAgent` | Generates a patch for the selected finding |
| `TestingAgent` | Runs security and regression checks and classifies the outcome |
| `RepositoryTool` | Validates and inspects the ingested repository |
| `ScannerTool` | Runs the Semgrep CLI and normalizes its JSON output |
| `RAGTool` | Queries the retriever behind a narrow interface |
| `PatchTool` | Builds, applies and diffs patches |
| `TestingTool` | Builds sandbox execution requests against a `SandboxRunner` |

## Stack

| Layer | Technology |
|---|---|
| Backend API | FastAPI, Pydantic v2, pydantic-settings |
| Persistence | PostgreSQL, SQLAlchemy, Alembic |
| Agent orchestration | LangGraph |
| LLM access | LangChain `init_chat_model`, provider-agnostic (Groq, OpenAI, Gemini, Anthropic) |
| Static analysis | Semgrep CLI |
| Retrieval | Qdrant, Cohere embeddings |
| Test execution | Docker sandbox image (`codeguard-sandbox:latest`), pytest, jest, vitest |
| Frontend | React 19, TypeScript, Vite, Tailwind CSS, React Router, TanStack Query |
| Frontend tests | Vitest, Testing Library |

## Repository layout

```text
backend/
  app/
    agents/        orchestrator and the four specialist agents
    api/           exception handlers, middleware (context, headers, rate limit)
    controllers/   routers: repositories, scans, findings, patches, reports
    core/          settings, LLM client, LangGraph graph/nodes/workflow/state
    db/            engine and session helpers, Alembic migrations
    models/        SQLAlchemy models (8 tables)
    rag/           chunking, ingestion, embeddings, Qdrant store, retriever
    sandbox/       Docker runner, container manager, execution policy, limits
    schemas/       Pydantic request/response contracts
    services/      repository, scan, finding, patch, report services
    tools/         repository, scanner, rag, patch, testing tools
  scripts/         seed_dev_data.py
  tests/           unit and agent tests
frontend/
  src/app/         providers and router
  src/features/    dashboard, repositories, scans, findings, patches, reports, settings
  src/services/    typed API client per resource
  src/components/  layout shell and UI primitives
docs/              product overview, backend and frontend specs, security guidelines
infrastructure/    docker-compose.yml (Postgres, Qdrant, Redis)
```

## Getting started

Prerequisites: Python 3.11+, Node.js 20+, Docker, the Semgrep CLI, and Git.

### 1. Infrastructure

```bash
docker compose -f infrastructure/docker-compose.yml up -d
```

This starts Postgres 16 (5432), Qdrant 1.13 (6333 REST, 6334 gRPC) and Redis 7 (6379), all bound to `127.0.0.1`.

### 2. Backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env               # then fill in the values listed below
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

Build the sandbox image used for test execution:

```bash
docker build -t codeguard-sandbox:latest backend/app/sandbox
```

Optional development data (a local user and a default project):

```bash
python scripts/seed_dev_data.py
```

With `DEBUG=true` and `APP_ENV` not set to `production`, the OpenAPI docs are at `http://127.0.0.1:8000/docs`. `GET /health` reports the status of Postgres, Qdrant and the Docker daemon.

Dependency note: `requirements.txt` currently lists only `pydantic`, `pydantic-settings`, `langchain` and `pytest`. The backend also imports `fastapi`, `uvicorn`, `sqlalchemy`, `psycopg`, `alembic`, `langgraph`, `qdrant-client`, `cohere` (RAG embeddings), the `docker` SDK, `python-multipart` (file upload) and `httpx` (tests). Install those as well, or extend `requirements.txt` first.

### 3. Frontend

```bash
cd frontend
npm install
npm run dev
```

The app runs at `http://localhost:5173`. Vite proxies `/api` and `/health` to `127.0.0.1:8000` (`frontend/vite.config.ts`), so no CORS setup is needed in development.

## API

All routes live under `/api/v1`.

| Method | Path | Purpose |
|---|---|---|
| POST | `/repositories/upload` | Upload a ZIP archive (`project_id`, optional `name`, `file`) |
| POST | `/repositories/import-git` | Shallow-clone a public HTTPS Git repository |
| GET | `/repositories` | List repositories |
| GET | `/repositories/{id}` | Repository detail |
| DELETE | `/repositories/{id}` | Delete a repository |
| POST | `/scans` | Start a scan; the run executes as a background task (202) |
| GET | `/scans` | List scans, filter by repository and status |
| GET | `/scans/{id}` | Scan detail with progress |
| POST | `/scans/{id}/cancel` | Cancel a running scan |
| GET | `/findings` | List findings |
| GET | `/findings/scans/{scan_id}/summary` | Severity summary for a scan |
| GET | `/findings/{id}` | Finding detail with evidence and code location |
| PATCH | `/findings/{id}/status` | Update a finding's review status |
| GET | `/patches` | List patches |
| GET | `/patches/{id}` | Patch detail with diff |
| POST | `/patches/{id}/review` | Record a review decision (accept or reject) |
| GET | `/reports` | List reports |
| GET | `/reports/scans/{scan_id}` | Report for a scan |
| GET | `/reports/scans/{scan_id}/export` | Export the report as Markdown |
| GET | `/reports/{id}` | Report by ID |

Every response passes through middleware that adds a request ID, security headers and a rate limit of 30 requests per minute.

## Configuration

Settings load from environment variables or `backend/.env` (see `backend/.env.example`).

Declared in `backend/app/core/config.py`:

| Variable | Default | Notes |
|---|---|---|
| `APP_ENV` | `development` | `development`, `testing` or `production` |
| `DEBUG` | `true` | Enables API docs outside production |
| `SECRET_KEY` | empty | Required when `APP_ENV=production` |
| `DATABASE_URL` | local Postgres | SQLAlchemy URL, `postgresql+psycopg://...` |
| `LLM_PROVIDER` | unset | `groq`, `openai`, `gemini` or `anthropic` |
| `LLM_MODEL` | unset | Must be set together with `LLM_PROVIDER` |
| `LLM_API_KEY` | unset | Required for any LLM call |
| `EMBEDDING_MODEL` | `embed-english-v3.0` | Cohere embedding model |
| `REPOSITORY_STORAGE_PATH` | `./data/repositories` | Where ingested repositories are stored |
| `MAX_UPLOAD_SIZE_MB` | `100` | Upload limit |
| `DOCKER_SANDBOX_ENABLED` | `true` | Turns sandbox execution on or off |
| `SANDBOX_NETWORK_DISABLED` | `true` | Sandbox containers run with no network |
| `LOG_LEVEL` | `INFO` | `DEBUG` through `CRITICAL` |

Read straight from the process environment, so export them in your shell rather than relying on `.env`: `QDRANT_URL` (default `http://localhost:6333`), `QDRANT_API_KEY`, `QDRANT_LOCAL_PATH`, and `COHERE_API_KEY`. Without `COHERE_API_KEY`, the scan runs with RAG retrieval disabled.

The Qdrant collection name defaults to `security_knowledge`, and the sandbox image, timeout and resource limits default to the constants in `app/sandbox/execution_policy.py` and `app/sandbox/resource_limits.py`.

## Sandbox model

Test execution runs in a container built from `backend/app/sandbox/Dockerfile` and controlled by `execution_policy.py` and `resource_limits.py`:

- Non-root user, UID/GID 65532.
- `network_mode="none"`, read-only root filesystem, `cap_drop=["ALL"]`.
- Limits: 1 CPU, 512 MB memory, 128 PID ceiling, 180 s timeout, 128 MB tmpfs scratch, 1 MB log cap.
- Only allowlisted runners are accepted: pytest, unittest, npm and npx scripts, jest, vitest.
- A sanitized environment is passed in; no application secrets reach the container.

## Testing

```bash
cd backend && pytest        # unit tests and agent tests
cd frontend && npm test     # Vitest
```

Backend test settings come from `backend/pyproject.toml` (`testpaths = ["tests"]`).

## Design boundaries

- Findings come from a deterministic scanner first; the LLM explains and ranks them, it does not invent them.
- A patch is a proposal. It is only reported as verified after security and regression tests pass in the sandbox.
- Reports distinguish verified, partially verified, failed and unverified outcomes.
- Untrusted code is always treated as untrusted, even when it comes from the user's own repository.

## Status

Implemented: repository ingestion (ZIP and Git), scan orchestration with background execution, Semgrep integration, the RAG pipeline, patch generation and review, sandboxed test execution, reports with Markdown export, the React dashboard, and the test suites on both sides.

Not yet in place:

- Authentication routes. The `User` model, `SECRET_KEY` and token settings exist, but no auth endpoints are wired, so the API is unauthenticated today.
- A projects router. Projects exist in the data model and are created by the seed script; repositories reference a `project_id`.
- `requirements.txt` does not list every dependency the code imports (see the note above).
