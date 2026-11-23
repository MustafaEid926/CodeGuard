# CodeGuard

**CodeGuard** is an AI-assisted code-security platform that analyzes software repositories, identifies vulnerabilities, researches secure-coding guidance, proposes fixes, and validates proposed patches in an isolated test environment.

> **Repository status:** Architecture scaffold only. This repository contains documentation and directory placeholders. It intentionally contains **no application implementation, executable code, dependencies, or generated configuration**.

## 1. Product vision

CodeGuard helps developers and teams understand security weaknesses in their code and evaluate candidate remediations. It combines deterministic security tooling with AI-assisted analysis and patch generation.

### Primary audiences
- Individual developers
- Development teams
- Security engineers and AppSec teams
- Engineering leads and organizations

### Core user capabilities
1. Create or select a repository project.
2. Provide source code through ZIP upload or a Git repository URL.
3. Start a security scan and follow its progress.
4. Review findings, severity, evidence, and affected code locations.
5. Inspect relevant security guidance and references.
6. Request a proposed patch for a selected finding.
7. Review the patch diff before accepting or exporting it.
8. Run security and regression validation against the proposed patch.
9. View a report containing findings, patch status, test outcomes, and limitations.

### Explicit product boundaries
- CodeGuard does not automatically merge or deploy patches.
- The original repository is never modified by the repair workflow.
- Uploaded code is untrusted and must be processed in an isolated environment.
- A generated patch is not considered verified merely because an LLM produced it.
- Reports must distinguish verified, partially verified, failed, and unverified outcomes.

## 2. Technology decisions

| Area | Selected technology | Responsibility |
|---|---|---|
| Frontend | React + TypeScript + Vite | Independent browser client |
| Styling | Tailwind CSS | UI styling and design system |
| Visual direction | Dark Professional Security Dashboard | Consistent security-focused interface |
| Backend API | FastAPI | REST API and application entry point |
| Backend architecture | MVC + Service Layer | Separation of API, persistence, and business logic |
| ORM | SQLAlchemy | Relational persistence |
| Database migrations | Alembic | PostgreSQL schema evolution |
| Operational database | PostgreSQL | Users/projects/repositories/scans/findings/patches/reports |
| Agent orchestration | LangGraph | Stateful workflow and agent coordination |
| LLM | API-based provider abstraction | Analysis and patch-generation model access |
| RAG vector store | Qdrant | Retrieval of security knowledge |
| Embeddings | Pretrained embedding model | Vector representations of knowledge documents |
| Security scanner | Semgrep | Deterministic static-analysis findings |
| Test framework | Pytest | Automated tests and regression checks |
| Execution sandbox | Docker | Isolated execution of untrusted repository code |
| API validation | Pydantic | Request and response contracts |

The frontend and backend are separate applications. They may live in the same Git repository (monorepo) while remaining independently structured, developed, tested, and deployable.

## 3. System architecture

```text
┌─────────────────────────────────────────────────────────────┐
│                    Frontend Application                     │
│              React + TypeScript + Vite                      │
│                                                             │
│ Dashboard · Projects · Repository Upload · Scans            │
│ Findings · Patch Viewer · Reports · Settings                │
└──────────────────────────────┬──────────────────────────────┘
                               │ HTTPS / REST API
                               ▼
┌─────────────────────────────────────────────────────────────┐
│                    Backend Application                      │
│                         FastAPI                              │
│                                                             │
│ Controllers / API Routes → Pydantic Schemas                 │
│              ↓                                              │
│           Service Layer                                     │
│              ↓                                              │
│  Repository · Scan · Finding · Patch · Report Services      │
│              ↓                                              │
│             LangGraph Workflow                              │
│                                                             │
│ Orchestrator                                                │
│ ├── Security Agent                                          │
│ ├── Research Agent                                          │
│ ├── Repair Agent                                            │
│ └── Testing Agent                                           │
└──────────────┬──────────────────────┬───────────────────────┘
               │                      │
               ▼                      ▼
┌────────────────────────┐  ┌────────────────────────────────┐
│ Infrastructure & Tools │  │ Persistence                    │
│                        │  │                                │
│ Semgrep Scanner        │  │ PostgreSQL                     │
│ Qdrant RAG             │  │ LangGraph Checkpointer         │
│ Patch Engine           │  │                                │
│ Docker Sandbox         │  └────────────────────────────────┘
│ Pytest Runner          │
│ Git / ZIP Handler      │
└────────────────────────┘
```

### Architectural responsibilities

- **Frontend:** user experience, navigation, forms, visualization, progress display, and user review/approval interactions.
- **Controllers:** HTTP routing, request handling, authentication/authorization integration, and response mapping. Controllers should remain thin.
- **Schemas:** Pydantic request/response contracts and validation.
- **Models:** SQLAlchemy persistence models.
- **Services:** application use cases and business rules; coordinate repositories, scans, patches, reports, and workflows.
- **LangGraph:** workflow state, routing, retries, and coordination of specialized agents.
- **Agents:** focused reasoning tasks. Agents do not directly expose public HTTP endpoints.
- **Tools:** controlled interfaces to scanners, repositories, RAG, patching, and test execution.
- **PostgreSQL:** canonical operational records.
- **Qdrant:** vector retrieval for security knowledge. It is not the source of truth for scan or repository records.
- **Docker sandbox:** constrained execution boundary for untrusted source code and tests.

## 4. Multi-agent workflow

The workflow is coordinated by an Orchestrator and uses four specialized agents.

### Orchestrator
- Receives a scan/repair workflow request from the service layer.
- Maintains and routes workflow state.
- Invokes the required specialist nodes.
- Evaluates validation results.
- Controls bounded retries and terminal outcomes.
- Persists workflow state through a LangGraph checkpointer.

### Security Agent
- Interprets Semgrep findings and relevant code context.
- Deduplicates or groups related findings where appropriate.
- Assesses severity and remediation priority.
- Selects or recommends a finding for repair.

### Research Agent
- Retrieves relevant security knowledge from Qdrant.
- Uses curated OWASP, CWE, and secure-coding material.
- Returns relevant guidance and evidence to the repair stage.
- Must provide traceable source references where available.

### Repair Agent
- Examines the finding, source context, and retrieved guidance.
- Proposes a patch.
- Applies it only to a temporary working copy.
- Produces a reviewable diff and explanation.
- Never changes the original repository.

### Testing Agent
- Executes configured security and regression checks in the Docker sandbox.
- Compares post-patch outcomes with baseline results.
- Reports pass/fail status, logs, and limitations.
- Does not declare a patch safe if required checks were skipped or inconclusive.

### Workflow

1. Receive repository.
2. Inspect and validate repository.
3. Create an immutable working snapshot.
4. Run baseline tests where supported.
5. Run Semgrep security scan.
6. Analyze findings.
7. Retrieve security guidance from Qdrant.
8. Generate and apply a candidate patch to a temporary copy.
9. Run security and regression tests in Docker.
10. Evaluate results.
11. If validation fails, analyze the failure and retry within a strict configured limit (maximum two repair retries in v1).
12. Generate the report.

A successful security check **and** successful regression validation can result in a `VERIFIED` patch status. Incomplete evidence should produce `PARTIALLY_VERIFIED` or `UNVERIFIED`, not a success claim.

## 5. Repository layout

```text
CodeGuard/
├── README.md
├── docs/
│   ├── architecture/
│   │   ├── frontend-architecture-specification.md
│   │   └── backend-architecture-specification.md
│   ├── product/
│   │   └── product-overview.md
│   └── engineering/
│       └── security-and-development-guidelines.md
│
├── frontend/
│   ├── public/
│   └── src/
│       ├── app/
│       ├── assets/
│       ├── components/
│       │   ├── common/
│       │   ├── layout/
│       │   └── ui/
│       ├── features/
│       │   ├── auth/
│       │   ├── dashboard/
│       │   ├── projects/
│       │   ├── repositories/
│       │   ├── scans/
│       │   ├── findings/
│       │   ├── patches/
│       │   ├── reports/
│       │   └── settings/
│       ├── hooks/
│       ├── lib/
│       ├── services/
│       ├── types/
│       └── utils/
│
├── backend/
│   ├── app/
│   │   ├── controllers/
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── services/
│   │   ├── agents/
│   │   ├── core/
│   │   │   └── langgraph/
│   │   ├── tools/
│   │   ├── rag/
│   │   ├── sandbox/
│   │   ├── db/
│   │   │   └── migrations/
│   │   ├── api/
│   │   │   └── middleware/
│   │   └── main.py
│   └── tests/
│       ├── unit/
│       ├── integration/
│       ├── agents/
│       ├── security/
│       ├── regression/
│       └── benchmark/
│
├── infrastructure/
│   ├── docker/
│   ├── qdrant/
│   └── postgres/
│
└── .gitignore
```

The archive contains empty directory placeholders (represented by `.gitkeep`) so the structure survives ZIP extraction. The placeholders are not implementation files.

### Frontend directory responsibilities

| Path | Purpose |
|---|---|
| `frontend/public/` | Static public assets served as-is |
| `frontend/src/app/` | Application bootstrap, routing, providers, and global setup |
| `assets/` | Imported images, icons, fonts, and static design assets |
| `components/common/` | Reusable application-level components |
| `components/layout/` | App shell, navigation, sidebar, header, and page layouts |
| `components/ui/` | Primitive UI components and design-system building blocks |
| `features/auth/` | Authentication screens and related UI |
| `features/dashboard/` | Overview metrics, recent activity, and summary widgets |
| `features/projects/` | Project listing, creation, details, and project-level navigation |
| `features/repositories/` | Repository connection, ZIP upload, and repository details |
| `features/scans/` | Scan creation, status, progress, and scan history |
| `features/findings/` | Vulnerability list, filters, severity, and finding details |
| `features/patches/` | Patch requests, diff viewer, validation status, and review actions |
| `features/reports/` | Final reports and export-oriented views |
| `features/settings/` | User and workspace settings |
| `hooks/` | Shared React hooks |
| `lib/` | Configured third-party libraries and low-level clients |
| `services/` | API client and endpoint-specific communication modules |
| `types/` | Shared TypeScript types and API contract types |
| `utils/` | Small framework-independent frontend utilities |

### Backend directory responsibilities

| Path | Purpose |
|---|---|
| `controllers/` | FastAPI routers/controllers; translate HTTP requests into service calls |
| `models/` | SQLAlchemy database models |
| `schemas/` | Pydantic request, response, and validation schemas |
| `services/` | Business use cases and orchestration between application components |
| `agents/` | Specialized agent role definitions and agent-level behavior |
| `core/` | Configuration, LLM provider abstraction, and shared core facilities |
| `core/langgraph/` | Graph construction, state definitions, nodes, and workflow routing |
| `tools/` | Controlled adapters for repository, scanner, RAG, patch, and test tools |
| `rag/` | Knowledge ingestion, embeddings, Qdrant integration, and retrieval |
| `sandbox/` | Docker execution orchestration and sandbox image definition |
| `db/` | Database base, session management, and migration location |
| `api/` | API-level exceptions and middleware |
| `tests/unit/` | Isolated unit tests |
| `tests/integration/` | Cross-component and database/API integration tests |
| `tests/agents/` | Agent and graph behavior tests |
| `tests/security/` | Security-boundary and abuse-case tests |
| `tests/regression/` | Regression validation tests |
| `tests/benchmark/` | Evaluation datasets, benchmark harnesses, and metrics |

## 6. Database responsibilities

PostgreSQL is the source of truth for operational data.

| Table / aggregate | Purpose |
|---|---|
| `users` | User accounts and identity references, if authentication is in scope |
| `projects` | User/team-owned project grouping |
| `repositories` | Repository metadata and source information |
| `scans` | Scan request, lifecycle state, timestamps, and summary |
| `vulnerabilities` | Finding identity, rule, severity, location, and evidence |
| `patches` | Proposed changes, diff, status, and association with findings |
| `test_results` | Baseline and post-patch validation outcomes |
| `reports` | Final scan/repair report and evidence references |

The exact relational schema, tenancy model, and authentication provider must be finalized during implementation planning. Do not duplicate Qdrant vectors in PostgreSQL unless a specific operational requirement justifies it.

LangGraph checkpoint data may also use PostgreSQL through the supported checkpointer integration. Keep workflow/checkpoint tables logically separate from application domain tables.

## 7. API surface (initial contract proposal)

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/v1/repositories/upload` | Upload a ZIP repository |
| `POST` | `/api/v1/repositories/github` | Register a Git repository URL |
| `GET` | `/api/v1/repositories/{repository_id}` | Retrieve repository details |
| `GET` | `/api/v1/repositories` | List accessible repositories |
| `POST` | `/api/v1/scans` | Start a scan; return a scan ID quickly |
| `GET` | `/api/v1/scans/{scan_id}` | Retrieve scan status and summary |
| `GET` | `/api/v1/scans/{scan_id}/findings` | List scan findings |
| `GET` | `/api/v1/findings/{finding_id}` | Retrieve finding details |
| `POST` | `/api/v1/patches` | Request a patch for a finding |
| `GET` | `/api/v1/patches/{patch_id}` | Retrieve patch and status |
| `POST` | `/api/v1/patches/{patch_id}/retry` | Request a bounded repair retry |
| `GET` | `/api/v1/reports/{report_id}` | Retrieve final report |

These endpoints are a starting contract, not a claim that every route is already implemented. Use versioned APIs and define request/response schemas, error formats, pagination, authorization, and status enums before frontend integration.

Long-running scans and repair workflows should be asynchronous from the client's perspective. The initial request should return an identifier; the client can poll status in v1. WebSocket or server-sent events may be added later if justified.

## 8. User flows

### Flow A — Add a repository
1. User opens Projects or Repositories.
2. User uploads a ZIP or provides a Git URL.
3. Frontend validates basic input and submits it to the API.
4. Backend validates the source, stores repository metadata, and prepares a safe workspace.
5. Frontend displays repository details and readiness status.

### Flow B — Run a scan
1. User selects a repository and starts a scan.
2. Backend creates a scan record and queues/starts workflow execution.
3. Frontend receives a scan ID and displays progress.
4. User can leave and return to the scan page.
5. On completion, the findings page becomes available.

### Flow C — Review a finding
1. User opens a scan's findings.
2. User filters by severity, category, or status.
3. User opens a finding.
4. UI presents description, location, evidence, scanner metadata, and relevant guidance.
5. User can request a patch.

### Flow D — Generate and validate a patch
1. User requests a patch for a finding.
2. Backend runs the repair workflow on a temporary copy.
3. UI displays patch generation and test progress.
4. User reviews the diff and validation results.
5. User may export or manually apply the patch; CodeGuard does not auto-merge.

### Flow E — Review report
1. User opens the completed scan report.
2. UI summarizes findings and remediation outcomes.
3. Each patch is labeled with a clear verification status.
4. User can inspect supporting evidence and test results.

## 9. Security requirements

Treat every uploaded repository, archive, dependency, script, and test as untrusted.

- Apply patches only to temporary working copies.
- Never modify the original repository automatically.
- Run untrusted code in constrained Docker containers.
- Disable network access in the sandbox by default.
- Run as a non-root user.
- Never use privileged containers.
- Never mount the host Docker socket into the sandbox.
- Apply CPU, memory, process, disk, and execution-time limits.
- Do not expose API keys, database credentials, or host secrets to the sandbox.
- Use an allowlist of supported test commands and execution profiles.
- Validate ZIP paths and reject path traversal (Zip Slip).
- Validate Git URLs and prevent SSRF, including localhost, private, link-local, and metadata-service destinations.
- Avoid arbitrary shell execution by agents; tools must expose narrow, validated operations.
- Authenticate and authorize all repository, scan, finding, patch, and report access.
- Keep audit events for security-sensitive operations.
- Sanitize logs and reports to avoid leaking secrets found in source code.
- Docker is a defense-in-depth boundary, not a perfect security guarantee. Document residual risk and consider stronger isolation for hostile workloads.

## 10. Development principles for the team

1. Frontend and backend are separate applications with explicit API contracts.
2. Keep domain/business logic out of controllers and React presentation components.
3. Keep agents focused; deterministic tools should perform deterministic work.
4. Treat model output as untrusted input and validate it before use.
5. Make workflows observable: statuses, timestamps, logs, and failure reasons.
6. Keep operations idempotent where practical.
7. Use explicit enums for lifecycle and verification states.
8. Never label a patch `VERIFIED` unless the required checks actually ran and passed.
9. Build incrementally: one feature, one test, then integrate.
10. Update architecture docs when a technology or boundary changes.

## 11. Suggested implementation order

1. Confirm product scope, roles, and API contracts.
2. Establish repository and frontend/backend application foundations.
3. Implement backend persistence and repository intake.
4. Implement frontend shell, navigation, and design system.
5. Integrate Semgrep and persist scan results.
6. Build Qdrant ingestion and retrieval.
7. Add LangGraph orchestration and checkpointer.
8. Implement patch generation and review UI.
9. Add Docker-based baseline and post-patch testing.
10. Complete reports, security hardening, and benchmark evaluation.

## 12. AI-assistant implementation instructions

When this repository is provided to an AI coding assistant:

- Read this README and the relevant frontend/backend specification before changing files.
- Implement only the file or feature explicitly requested by the user.
- Do not invent new architectural decisions where the documentation already defines them.
- If a required decision is genuinely missing, state the options and ask before making a consequential choice.
- Preserve the separation between `frontend/` and `backend/`.
- Do not put frontend code in the backend application or vice versa.
- Do not treat `.gitkeep` files as implementation.
- Add tests for implemented behavior.
- Update relevant documentation when contracts or architecture change.
- Do not claim that a feature, test, sandbox boundary, or security property exists unless it has actually been implemented and verified.

---
**CodeGuard v1.0 — Architecture scaffold.**
