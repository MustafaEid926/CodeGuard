# CodeGuard — Backend Architecture Specification

**Version:** 1.0  
**Status:** Proposed architecture specification  
**Application:** `backend/`  
**Stack:** FastAPI + SQLAlchemy + PostgreSQL + Alembic + LangGraph + Qdrant + Semgrep + Docker + Pytest

## 1. Purpose

This document defines the backend architecture, module responsibilities, domain boundaries, workflow, persistence, API surface, security constraints, and testing expectations for CodeGuard.

This is an architecture specification only. It does not contain implementation code.

## 2. Backend responsibilities

The backend is responsible for:
- Exposing versioned REST APIs to the independent frontend.
- Validating and managing repository intake.
- Persisting projects, repositories, scans, findings, patches, test results, and reports.
- Running deterministic static analysis through Semgrep.
- Retrieving security knowledge through Qdrant.
- Coordinating AI-assisted analysis and repair through LangGraph.
- Running baseline and post-patch checks in a constrained Docker sandbox.
- Producing traceable reports and workflow status.
- Enforcing authentication, authorization, and security boundaries.

The backend is authoritative for all durable business state and workflow outcomes.

## 3. Technology decisions

| Area | Technology | Responsibility |
|---|---|---|
| API framework | FastAPI | REST endpoints and dependency integration |
| Architecture | MVC + Service Layer | Application separation |
| ORM | SQLAlchemy | Database mapping |
| Database | PostgreSQL | Operational persistence |
| Migrations | Alembic | Schema migration management |
| Agent workflow | LangGraph | Stateful graph execution and routing |
| LLM | API-based provider abstraction | Model access without coupling domain logic to one provider |
| Vector database | Qdrant | Security knowledge retrieval |
| Embeddings | Pretrained embedding model | Vectorization of knowledge documents |
| Static analysis | Semgrep | Deterministic source scanning |
| Sandbox | Docker | Constrained execution of untrusted code |
| Test framework | Pytest | Unit, integration, agent, and regression tests |
| Validation | Pydantic | API and structured data validation |

## 4. Architecture overview

```text
Frontend Client
      │ HTTPS / REST
      ▼
FastAPI Presentation Layer
 ├── Controllers / Routers
 ├── Pydantic Schemas
 └── API Middleware / Exceptions
      │
      ▼
Service Layer
 ├── Repository Service
 ├── Scan Service
 ├── Patch Service
 └── Report Service
      │
      ├───────────────────────────────┐
      ▼                               ▼
LangGraph Workflow                Persistence
 ├── Orchestrator                 ├── PostgreSQL
 ├── Security Agent               └── LangGraph Checkpointer
 ├── Research Agent
 ├── Repair Agent
 └── Testing Agent
      │
      ▼
Controlled Tools & Infrastructure
 ├── Repository / ZIP / Git Handler
 ├── Semgrep Scanner
 ├── Qdrant RAG Retriever
 ├── Patch Engine
 ├── Docker Sandbox Runner
 └── Pytest Runner
```

## 5. MVC + Service Layer

MVC is applied at the API application level, not as server-rendered HTML MVC.

| Component | CodeGuard implementation | Responsibility |
|---|---|---|
| Model | SQLAlchemy models | Domain persistence representation |
| View | Independent React frontend | Actual user-facing interface |
| Controller | FastAPI routers/controllers | HTTP request/response handling |
| Schema | Pydantic models | API contracts and validation |
| Service | Service classes | Application use cases and business rules |
| Agent layer | LangGraph | Workflow reasoning, routing, and coordination |

Pydantic schemas are API contracts, not the traditional MVC View. Controllers should be thin and delegate business operations to services. Services should depend on explicit interfaces/adapters rather than importing HTTP concerns.

## 6. Proposed backend folder structure

```text
backend/
├── app/
│   ├── controllers/
│   │   ├── repository_controller.py
│   │   ├── scan_controller.py
│   │   ├── finding_controller.py
│   │   ├── patch_controller.py
│   │   └── report_controller.py
│   ├── models/
│   │   ├── user.py
│   │   ├── project.py
│   │   ├── repository.py
│   │   ├── vulnerability.py
│   │   ├── scan.py
│   │   ├── patch.py
│   │   ├── test_result.py
│   │   └── report.py
│   ├── schemas/
│   │   ├── common_schema.py
│   │   ├── repository_schema.py
│   │   ├── scan_schema.py
│   │   ├── vulnerability_schema.py
│   │   ├── patch_schema.py
│   │   └── report_schema.py
│   ├── services/
│   │   ├── repository_service.py
│   │   ├── scan_service.py
│   │   ├── finding_service.py
│   │   ├── patch_service.py
│   │   └── report_service.py
│   ├── agents/
│   │   ├── orchestrator.py
│   │   ├── security_agent.py
│   │   ├── research_agent.py
│   │   ├── repair_agent.py
│   │   └── testing_agent.py
│   ├── core/
│   │   ├── config.py
│   │   ├── llm.py
│   │   └── langgraph/
│   │       ├── graph.py
│   │       ├── state.py
│   │       ├── nodes.py
│   │       └── workflow.py
│   ├── tools/
│   │   ├── repository_tool.py
│   │   ├── scanner_tool.py
│   │   ├── rag_tool.py
│   │   ├── patch_tool.py
│   │   └── testing_tool.py
│   ├── rag/
│   │   ├── ingestion.py
│   │   ├── embeddings.py
│   │   ├── retriever.py
│   │   └── vector_store.py
│   ├── sandbox/
│   │   ├── docker_runner.py
│   │   └── Dockerfile
│   ├── db/
│   │   ├── base.py
│   │   ├── session.py
│   │   └── migrations/
│   ├── api/
│   │   ├── exceptions.py
│   │   └── middleware/
│   └── main.py
└── tests/
    ├── unit/
    ├── integration/
    ├── agents/
    ├── security/
    ├── regression/
    └── benchmark/
```

### File and directory responsibilities

#### `app/controllers/`
| File | Responsibility |
|---|---|
| `repository_controller.py` | Repository upload, Git URL registration, list, and detail routes |
| `scan_controller.py` | Start scan and retrieve scan status/history |
| `finding_controller.py` | Retrieve finding lists and individual finding details |
| `patch_controller.py` | Request patch, retrieve patch, and request bounded retry |
| `report_controller.py` | Retrieve final report and report export metadata |

Controllers should parse/validate requests, invoke services, and map results to response schemas. They should not contain scanner, agent, database workflow, or patch-generation logic.

#### `app/models/`
| File | Responsibility |
|---|---|
| `user.py` | User identity and ownership relationships if authentication is included |
| `project.py` | Project grouping and ownership/team association |
| `repository.py` | Repository source, metadata, and storage/workspace references |
| `vulnerability.py` | Security finding data and scanner evidence |
| `scan.py` | Scan lifecycle, configuration, timestamps, and summary |
| `patch.py` | Candidate patch, diff reference, status, and finding association |
| `test_result.py` | Baseline and post-patch test execution records |
| `report.py` | Final report metadata and outcome |

#### `app/schemas/`
| File | Responsibility |
|---|---|
| `common_schema.py` | Shared pagination, error, and common response structures |
| `repository_schema.py` | Repository create/upload/list/detail request and response contracts |
| `scan_schema.py` | Scan creation, status, and summary contracts |
| `vulnerability_schema.py` | Finding list/detail contracts |
| `patch_schema.py` | Patch request, diff, status, and retry contracts |
| `report_schema.py` | Report response and export contracts |

#### `app/services/`
| File | Responsibility |
|---|---|
| `repository_service.py` | Repository intake use cases, metadata lifecycle, and workspace coordination |
| `scan_service.py` | Scan creation, workflow launch, status retrieval, and scan lifecycle |
| `finding_service.py` | Finding retrieval, filtering, and association with scans |
| `patch_service.py` | Patch request lifecycle, workflow invocation, retry policy, and patch status |
| `report_service.py` | Report assembly, persistence, and retrieval |

#### `app/agents/`
| File | Responsibility |
|---|---|
| `orchestrator.py` | Coordinates agent execution and workflow decisions |
| `security_agent.py` | Analyzes scanner findings, context, severity, and priority |
| `research_agent.py` | Retrieves and summarizes relevant security knowledge from Qdrant |
| `repair_agent.py` | Proposes a patch and applies it only to a temporary workspace |
| `testing_agent.py` | Coordinates test execution and interprets validation results |

The Orchestrator is the coordinator, not a fifth specialist that duplicates the other agents' work.

#### `app/core/`
| File | Responsibility |
|---|---|
| `config.py` | Typed application configuration and environment settings |
| `llm.py` | Provider abstraction and shared model-client construction |
| `langgraph/graph.py` | Graph assembly and compilation |
| `langgraph/state.py` | Typed workflow state definition |
| `langgraph/nodes.py` | Graph node adapters to agent/tool operations |
| `langgraph/workflow.py` | Routing rules, conditional transitions, and workflow entry points |

#### `app/tools/`
| File | Responsibility |
|---|---|
| `repository_tool.py` | Narrow, validated operations for ZIP/Git repository access |
| `scanner_tool.py` | Semgrep invocation and normalized finding output |
| `rag_tool.py` | Controlled Qdrant retrieval interface |
| `patch_tool.py` | Patch validation, application, diff creation, and artifact handling |
| `testing_tool.py` | Approved test profile selection and sandbox execution interface |

#### `app/rag/`
| File | Responsibility |
|---|---|
| `ingestion.py` | Loading, cleaning, chunking, and metadata preparation of security documents |
| `embeddings.py` | Embedding model abstraction and vector generation |
| `retriever.py` | Query construction, retrieval, filtering, and result ranking |
| `vector_store.py` | Qdrant collection lifecycle and storage adapter |

#### `app/sandbox/`
| File | Responsibility |
|---|---|
| `docker_runner.py` | Starts and monitors constrained sandbox jobs through a safe execution interface |
| `Dockerfile` | Defines the sandbox image and its minimal runtime dependencies |

#### `app/db/` and `app/api/`
| Path | Responsibility |
|---|---|
| `db/base.py` | SQLAlchemy declarative base and model metadata integration |
| `db/session.py` | Database engine/session lifecycle |
| `db/migrations/` | Alembic migration scripts location |
| `api/exceptions.py` | Consistent API exception mapping |
| `api/middleware/` | Cross-cutting HTTP middleware such as request IDs and security headers |
| `main.py` | FastAPI application construction and router registration |

## 7. Agent and workflow design

### 7.1 Orchestrator
Responsibilities:
- Accept workflow input from a service.
- Initialize workflow state and execution identifiers.
- Route tasks to specialized agents.
- Track progress and intermediate artifacts.
- Decide whether repair should be retried.
- Enforce a strict retry cap.
- Produce a terminal status and report input.

### 7.2 Security Agent
Inputs:
- Semgrep findings.
- Repository/file context.
- Scan metadata.

Outputs:
- Normalized finding analysis.
- Severity/priority recommendation.
- Relevant code context.
- Candidate finding for repair.

Semgrep output remains the scanner evidence; AI interpretation must be represented separately.

### 7.3 Research Agent
Inputs:
- Finding category, rule ID, language, and code context.

Outputs:
- Retrieved OWASP/CWE/secure-coding guidance.
- Relevant examples or remediation patterns.
- Source metadata and references.

Qdrant stores vectorized knowledge documents and metadata. Retrieval must preserve document/source attribution.

### 7.4 Repair Agent
Inputs:
- Finding and code context.
- Research results.
- Patch constraints.

Outputs:
- Proposed patch artifact.
- Unified diff.
- Explanation.
- Files changed.
- Any assumptions or unresolved uncertainty.

Patch application is restricted to a temporary copy. Model-generated paths and edits must be validated before application.

### 7.5 Testing Agent
Inputs:
- Baseline test record.
- Candidate patched workspace.
- Approved test profile.

Outputs:
- Security test result.
- Regression test result.
- Logs/artifact references.
- Skipped or unsupported checks.
- Validation summary.

### 7.6 Workflow sequence

1. Receive repository.
2. Inspect repository structure and supported language/runtime.
3. Create isolated immutable baseline snapshot.
4. Run baseline tests when a safe, supported test profile exists.
5. Run Semgrep.
6. Persist scan and finding records.
7. Security Agent analyzes findings.
8. Research Agent retrieves relevant knowledge from Qdrant.
9. Repair Agent generates and applies candidate patch to a temporary copy.
10. Testing Agent runs configured security and regression checks in Docker.
11. Orchestrator evaluates all required results.
12. If unsuccessful and retry budget remains, route failure context back to repair.
13. Persist patch status and test results.
14. Generate report.

### 7.7 Verification status semantics

- `VERIFIED`: required security and regression checks ran and passed; no required validation step was skipped.
- `PARTIALLY_VERIFIED`: some checks passed, but required evidence is incomplete or some supported checks could not run.
- `FAILED`: validation ran and failed, or the patch introduced a detected regression.
- `UNVERIFIED`: validation did not run or there is insufficient evidence to assess the patch.
- `PENDING`: patch/workflow has not reached a terminal validation state.

Do not conflate a successful patch-generation step with successful validation.

## 8. LangGraph state expectations

The exact state schema will be defined during implementation, but it should represent at least:
- Workflow/run ID.
- Repository ID and immutable workspace/snapshot reference.
- Scan ID.
- Current workflow stage and status.
- Scanner findings and selected finding.
- Security analysis.
- Retrieved knowledge and source metadata.
- Candidate patch and diff artifact references.
- Baseline test result references.
- Post-patch test result references.
- Retry count and retry limit.
- Error/failure details.
- Final verification outcome.
- Report ID or report payload reference.

Keep large source files, archives, logs, and patch artifacts in controlled artifact storage rather than bloating checkpoint state. State should store references and compact structured data.

Use a PostgreSQL-backed LangGraph checkpointer where supported. Keep checkpoint tables logically separate from application domain tables and define retention/cleanup policies.

## 9. Data and persistence

PostgreSQL is the operational source of truth.

| Entity/table | Main responsibility |
|---|---|
| Users | Identity and ownership references, if included |
| Projects | User/team project grouping |
| Repositories | Source metadata, origin, and workspace references |
| Scans | Scan lifecycle and configuration |
| Vulnerabilities | Findings, rule identifiers, severity, location, and evidence |
| Patches | Proposed diff, explanation, status, and finding association |
| Test results | Baseline/post-patch execution outcomes |
| Reports | Final result and evidence references |

Important data design principles:
- Use stable IDs and explicit foreign-key relationships.
- Store timestamps in a consistent timezone-aware format.
- Separate scanner evidence from AI-generated analysis.
- Track baseline and post-patch test results independently.
- Store artifact references rather than large binary payloads in relational rows where appropriate.
- Define retention and deletion behavior for uploaded source and generated artifacts.
- Enforce ownership/tenant scoping in every data-access path.

Qdrant stores security knowledge vectors and metadata, not operational scan records. PostgreSQL and Qdrant have distinct responsibilities.

## 10. API contract proposal

Prefix: `/api/v1`

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/repositories/upload` | Receive repository ZIP |
| `POST` | `/repositories/github` | Register a Git URL |
| `GET` | `/repositories` | List accessible repositories |
| `GET` | `/repositories/{repository_id}` | Retrieve repository |
| `POST` | `/scans` | Create scan and launch workflow |
| `GET` | `/scans/{scan_id}` | Retrieve scan state |
| `GET` | `/scans/{scan_id}/findings` | List findings for scan |
| `GET` | `/findings/{finding_id}` | Retrieve finding details |
| `POST` | `/patches` | Request patch for a finding |
| `GET` | `/patches/{patch_id}` | Retrieve patch and validation status |
| `POST` | `/patches/{patch_id}/retry` | Request retry within policy |
| `GET` | `/reports/{report_id}` | Retrieve report |

### API behavior requirements
- Use Pydantic schemas for all public request/response bodies.
- Return consistent error structures.
- Validate IDs and resource ownership.
- Add pagination/filtering to collection endpoints.
- Return a scan identifier promptly; do not hold the HTTP request open for the full scan.
- Make long-running workflow state queryable.
- Define idempotency behavior for retry and creation endpoints.
- Document status enums and transition rules.
- Keep API versioning explicit.

Polling is the v1 progress mechanism. Real-time streaming can be considered later without changing the underlying workflow semantics.

## 11. Repository intake requirements

### ZIP intake
- Enforce upload size limits.
- Validate archive structure and supported file types.
- Reject path traversal and Zip Slip.
- Prevent symlink/path escape behavior.
- Extract only into controlled temporary storage.
- Avoid executing project scripts during inspection.
- Record source metadata and content identity where appropriate.

### Git URL intake
- Accept only supported URL schemes and providers.
- Validate and normalize URLs.
- Prevent SSRF to localhost, private, link-local, and cloud metadata endpoints.
- Apply clone time, size, and depth limits.
- Do not embed credentials in logs or persisted plain-text URLs.
- Use a temporary checkout and immutable snapshot reference for each run.

## 12. Qdrant RAG design

Qdrant is the selected vector store for CodeGuard's security knowledge base.

### Knowledge sources
Potential curated sources include:
- OWASP guidance.
- CWE entries.
- Language-specific secure-coding guidance.
- Approved internal security standards.
- Carefully reviewed remediation examples.

Respect the licenses and terms of all ingested material.

### Ingestion responsibilities
1. Load approved source documents.
2. Normalize text and preserve source metadata.
3. Split documents into semantically useful chunks.
4. Generate embeddings.
5. Upsert vectors and metadata into the configured Qdrant collection.
6. Track document/source version and ingestion status.

### Retrieval responsibilities
- Embed the finding-oriented query.
- Apply metadata filters where useful (language, CWE, source, version).
- Retrieve relevant chunks.
- Return text with source identifiers and metadata.
- Avoid presenting retrieved material as a guarantee that a patch is correct.

The collection schema, embedding model, chunking strategy, and retrieval parameters should be recorded as versioned configuration so benchmark results can be reproduced.

## 13. Semgrep integration

- Invoke Semgrep through a controlled scanner adapter.
- Use approved rule sets and document their versions.
- Normalize findings into an internal finding schema.
- Preserve rule ID, severity, file path, line/column range, message, and evidence where available.
- Distinguish raw scanner output from AI-generated interpretation.
- Handle scanner timeout, unsupported language, and partial scan outcomes explicitly.

## 14. Patch lifecycle

1. Create a disposable working copy from the immutable repository snapshot.
2. Provide the repair agent only the necessary source context.
3. Validate proposed file paths and patch structure.
4. Apply patch to the disposable copy.
5. Generate a normalized diff.
6. Run validation in the sandbox.
7. Persist patch metadata, diff/artifact reference, and test outcomes.
8. Expose the patch for user review/export.
9. Retain the original repository unchanged.

A patch should have a lifecycle such as `REQUESTED → GENERATING → TESTING → VERIFIED/PARTIALLY_VERIFIED/FAILED/UNVERIFIED`. Exact states and transitions should be formalized in the implementation.

## 15. Docker sandbox security requirements

All repository code and tests are untrusted.

Mandatory baseline controls:
- Network disabled by default.
- Non-root execution.
- No privileged mode.
- No Docker socket mount.
- No host credential or secret mounts.
- CPU, memory, process, disk, and time limits.
- Read-only base filesystem where feasible; explicit writable temporary workspace only.
- Minimal sandbox image.
- Explicitly approved command/test profiles.
- Controlled artifact/log collection.
- Cleanup of containers and temporary workspaces after execution.
- Audit records for sandbox job start, completion, and failure.

Docker reduces risk but is not a perfect isolation boundary. The project must document residual risk and consider stronger isolation for hostile multi-tenant workloads.

## 16. LLM and agent safety

- Treat all model outputs as untrusted.
- Validate structured outputs against schemas.
- Do not allow agents unrestricted shell access.
- Tools should expose narrow operations with validated parameters.
- Do not pass secrets or unnecessary repository content to model providers.
- Define provider timeout, retry, rate-limit, and failure behavior.
- Record model/provider and prompt/config versions needed for reproducibility, while avoiding sensitive prompt/log leakage.
- Retrieved repository content and RAG documents may contain prompt-injection attempts; treat them as data, not instructions.
- Require deterministic validation before reporting a patch as verified.

## 17. Error handling and observability

The backend should provide:
- Request/correlation IDs.
- Structured logs.
- Explicit workflow stage and status.
- Scanner, LLM, RAG, and sandbox failure categories.
- Timeouts and bounded retries.
- Health/readiness endpoints.
- Metrics for scan duration, finding counts, patch outcomes, retries, and test execution.
- Audit events for repository intake, scan start, patch request, retry, and report access.

Do not log secrets, authentication tokens, or full source files by default.

## 18. Testing strategy

### Unit tests
- Services and domain rules.
- Schema validation.
- Status transition rules.
- Patch path and diff validation.
- URL and archive validation.

### Integration tests
- API + database.
- SQLAlchemy persistence.
- Qdrant adapter.
- Semgrep adapter.
- LangGraph checkpoint persistence.
- Artifact references and lifecycle.

### Agent tests
- State transitions.
- Tool invocation constraints.
- Failure routing and bounded retries.
- Structured output validation.
- Prompt-injection resistance tests.

### Security tests
- Zip Slip.
- SSRF.
- Unauthorized resource access.
- Sandbox configuration.
- Secret exposure.
- Arbitrary command attempts.
- Resource exhaustion limits.

### Regression and benchmark tests
- Baseline vs patched behavior.
- Known vulnerable/fixed code examples.
- Successful remediation without regression.
- False-positive and failed-fix tracking.
- Reproducible benchmark configuration.

The initial evaluation target is a curated benchmark of approximately 20–30 known cases, with metrics such as valid fixes without breakage, false positives, failure rate, and time to remediation.

## 19. Non-functional requirements

- Keep services cohesive and controllers thin.
- Use dependency injection for infrastructure adapters.
- Keep workflow execution independent of HTTP request lifetime.
- Persist enough state to recover or inspect interrupted workflows.
- Make retries bounded and observable.
- Keep database migrations explicit and reviewed.
- Keep source and artifact retention configurable.
- Design for clear ownership and access control.
- Avoid coupling core business logic to one LLM provider.

## 20. Out of scope for v1

Unless separately approved:
- Auto-merge or auto-commit.
- Automatic deployment.
- Arbitrary agent shell execution.
- Unrestricted network access from sandbox.
- Guaranteed support for every language/build system.
- Autonomous repair of every finding.
- Claiming full security certification from a scan.
- Multi-cloud distributed execution.

## 21. Implementation order

1. FastAPI foundation, configuration, database session, and health route.
2. SQLAlchemy models, Alembic, and core API contracts.
3. Repository ZIP/Git intake and safe workspace lifecycle.
4. Semgrep scanner adapter and scan persistence.
5. Finding APIs and frontend integration.
6. Qdrant ingestion, embeddings, and retrieval.
7. LangGraph state, nodes, routing, and PostgreSQL checkpointer.
8. Patch generation and temporary workspace application.
9. Docker sandbox and baseline/post-patch test execution.
10. Reports, observability, hardening, and benchmark evaluation.

## 22. Decisions still requiring explicit confirmation

These are intentionally not silently assumed by this specification:
- Authentication provider and exact authorization/tenant model.
- Artifact storage backend and retention policy.
- Supported languages and build/test profiles for v1.
- LLM provider/model and data-handling constraints.
- Embedding model, Qdrant collection schema, and chunking configuration.
- Whether a background task/queue system is needed beyond the initial workflow execution mechanism.
- Report export formats.
- Exact API pagination and error response schema.

## 23. Implementation instructions for AI coding assistants

- Read this document and the root README before implementing backend files.
- Implement only the requested module or feature.
- Preserve the MVC + Service Layer separation.
- Keep LangGraph responsible for workflow coordination, not HTTP routing.
- Keep Qdrant responsible for knowledge retrieval, not operational persistence.
- Use adapters for Semgrep, Qdrant, LLM providers, Docker, and repository operations.
- Never run untrusted repository code outside the sandbox.
- Add tests for every implemented behavior.
- Do not mark a patch verified unless required checks have actually passed.
- Ask before making consequential decisions listed as unresolved.
