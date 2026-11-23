# CodeGuard
## Technical Project Blueprint & Architecture Specification

**Version:** 1.0  
**Status:** Proposed Implementation Baseline  
**Project Type:** AI-Powered Application Security & Automated Code Repair Platform  
**Architecture:** Monorepo – Independent Frontend & Backend Applications

---

# 1. Project Overview

## 1.1 What is CodeGuard?

CodeGuard is an AI-powered application security platform designed to detect, analyze, repair, and verify software vulnerabilities in source code repositories.

The platform combines traditional static security analysis with AI-powered vulnerability understanding, Retrieval-Augmented Generation (RAG), multi-agent orchestration, automated patch generation, and isolated test execution.

CodeGuard is not simply a vulnerability scanner or an AI coding assistant.

It provides an end-to-end security remediation workflow:

1. Import a software repository.
2. Inspect the repository structure and supported languages.
3. Run baseline tests.
4. Scan the source code using Semgrep.
5. Analyze detected vulnerabilities.
6. Retrieve relevant security knowledge using RAG.
7. Generate proposed code patches.
8. Apply patches to temporary repository copies.
9. Execute security and regression tests inside Docker Sandbox.
10. Evaluate the results.
11. Present the proposed changes and verification evidence to the user.
12. Generate a detailed security report.

The original repository must never be modified automatically.

CodeGuard must never automatically merge changes into a user's repository.

The user retains control over accepting, rejecting, or exporting proposed patches.

## 1.2 Main Objectives

- Detect common software security vulnerabilities.
- Analyze vulnerabilities using code context rather than relying only on scanner output.
- Retrieve relevant security documentation and remediation guidelines.
- Generate context-aware security patches.
- Verify proposed patches through automated testing.
- Reduce false positives and unsuccessful repairs.
- Detect regressions introduced by generated patches.
- Provide transparent explanations and evidence.
- Support individual developers, development teams, and organizations.

## 1.3 Target Audience

CodeGuard is designed for three primary customer segments.

### Individual Developers
- Connect or upload personal repositories.
- Run security scans.
- Understand detected vulnerabilities.
- Generate and review patches.
- Download proposed changes.
- View security reports.

### Development Teams
- Manage multiple projects and repositories.
- Invite team members.
- Assign permissions.
- Review vulnerability findings.
- Review proposed patches.
- Monitor project security status.
- Track remediation activity.

### Companies and Security Teams
- Manage organizational workspaces.
- Monitor security across multiple projects.
- Manage members and permissions.
- Review security reports.
- Track unresolved vulnerabilities.
- Maintain an audit trail.
- Apply organization-level security policies.

---

# 2. Core Product Principles

The following principles must guide all implementation decisions.

### 2.1 Security First
User-provided source code must always be treated as untrusted input.

### 2.2 Human-in-the-Loop
AI-generated patches must be reviewed by users before being accepted or exported.

### 2.3 Isolated Execution
All untrusted code execution must happen inside restricted Docker environments.

### 2.4 Evidence-Based Verification
A patch must not be marked Verified merely because the LLM claims that it fixed the vulnerability.

Verification requires actual test results and comparison against the baseline.

### 2.5 Separation of Responsibilities
- MVC organizes the backend application.
- The Service Layer contains business logic.
- LangGraph orchestrates AI workflows.
- Qdrant provides vector retrieval.
- PostgreSQL stores operational application data.
- Docker isolates untrusted execution.
- React handles the user interface.

### 2.6 Independent Applications
Frontend and Backend are separate applications inside one Git repository.

Each application must have its own dependencies, configuration, tests, and development commands.

---

# 3. High-Level System Architecture

```text
                         CODEGUARD
                             |
              +--------------+--------------+
              |                             |
          FRONTEND                      BACKEND
              |                             |
      React + TypeScript                 FastAPI
           + Vite                           |
        Tailwind CSS                  Presentation Layer
              |                             |
       API Integration                 Controllers
              |                             |
              +---------- REST API ---------+
                                            |
                                      Service Layer
                                            |
                         +------------------+------------------+
                         |                  |                  |
                   Repository          Scan Service       Patch Service
                     Service               |                  |
                         |                  |                  |
                         +------------------+------------------+
                                            |
                                    Background Workers
                                            |
                                      Task Queue
                                            |
                                    LangGraph Workflow
                                            |
                                  Multi-Agent Architecture
                                            |
                  +-------------------------+----------------------+
                  |             |           |            |         |
             Orchestrator   Security     Research     Repair    Testing
                            Agent        Agent        Agent      Agent
                  |             |           |            |         |
                  +-------------+-----------+------------+---------+
                                            |
                                      Tools Layer
                                            |
             +---------------+--------------+---------------+
             |               |              |               |
           Semgrep         Qdrant       Patch Engine    Docker Sandbox
             |               |              |               |
             +---------------+--------------+---------------+
                                            |
                                  Persistence Layer
                                            |
                           +----------------+----------------+
                           |                                 |
                       PostgreSQL                         Qdrant
                     Operational Data                  Vector Data
                           |
                    LangGraph Checkpointer
```

## 3.1 Main Architectural Layers

### Frontend Layer
Responsible for:
- User interaction.
- Authentication screens.
- Dashboard rendering.
- Repository management.
- Scan monitoring.
- Vulnerability presentation.
- Patch review.
- Report visualization.

### API Layer
Implemented using FastAPI.

Responsible for:
- HTTP request handling.
- Authentication and authorization.
- Input validation.
- API response formatting.
- Request routing.
- Calling application services.

### Service Layer
Responsible for:
- Repository operations.
- Scan lifecycle management.
- Patch lifecycle management.
- Report generation.
- Database coordination.
- Workflow initiation.

Controllers must not contain complex business logic.

### Agent Layer
Implemented using LangGraph.

Responsible for:
- Workflow orchestration.
- Vulnerability analysis.
- Security knowledge retrieval.
- Patch generation.
- Test result evaluation.
- Retry decisions.

### Infrastructure Layer
Responsible for:
- Database connectivity.
- Vector search.
- Background task execution.
- Container execution.
- File management.
- External integrations.

---

# 4. Repository Structure

The project uses a Monorepo architecture.

Frontend and Backend must remain independent applications.

```text
CodeGuard/
│
├── frontend/
│
├── backend/
│
├── docs/
│
├── infra/
│
├── scripts/
│
├── .gitignore
│
└── README.md
```

## 4.1 Root Directory

| File / Directory | Responsibility |
|---|---|
| frontend/ | Complete React frontend application |
| backend/ | Complete FastAPI backend application |
| docs/ | Technical documentation and architecture specifications |
| infra/ | Infrastructure configuration and deployment resources |
| scripts/ | Shared development and maintenance scripts |
| .gitignore | Defines files excluded from Git |
| README.md | Main project specification and development guide |

---

# 5. Frontend Architecture

## 5.1 Frontend Technology Stack

| Component | Technology |
|---|---|
| Framework | React |
| Language | TypeScript |
| Build Tool | Vite |
| Styling | Tailwind CSS |
| API Communication | REST API |
| Routing | React Router |
| Server State | TanStack Query |
| HTTP Client | Axios |
| Form Validation | Zod |
| Form Management | React Hook Form |
| Unit Testing | Vitest |
| Component Testing | React Testing Library |
| End-to-End Testing | Playwright |
| Icons | Lucide React |

These are the recommended frontend implementation defaults. Additional libraries require a clear architectural reason.

## 5.2 Frontend Design Direction

**Dark Professional Security Dashboard**

The interface should communicate:
- Professionalism.
- Security.
- Technical precision.
- Trust.
- Clarity.
- Operational visibility.

Design principles:

- Dark navy and charcoal backgrounds.
- Clear typography and hierarchy.
- High-contrast text.
- Consistent spacing.
- Reusable UI components.
- Clear vulnerability severity indicators.
- Professional code editor and diff viewer.
- Responsive dashboard layout.

Avoid excessive animations, decorative gradients, and unnecessary visual complexity.

Severity colors must be consistent throughout the application.

## 5.3 Frontend Folder Structure

```text
frontend/
│
├── public/
│   ├── favicon.svg
│   └── images/
│
├── src/
│   │
│   ├── app/
│   │   ├── App.tsx
│   │   ├── router.tsx
│   │   ├── providers.tsx
│   │   └── query-client.ts
│   │
│   ├── assets/
│   │   ├── images/
│   │   ├── icons/
│   │   └── fonts/
│   │
│   ├── components/
│   │   ├── ui/
│   │   ├── layout/
│   │   ├── feedback/
│   │   ├── data-display/
│   │   └── common/
│   │
│   ├── features/
│   │   │
│   │   ├── auth/
│   │   │   ├── components/
│   │   │   ├── pages/
│   │   │   ├── hooks/
│   │   │   ├── services/
│   │   │   └── types/
│   │   │
│   │   ├── workspaces/
│   │   │   ├── components/
│   │   │   ├── pages/
│   │   │   ├── hooks/
│   │   │   ├── services/
│   │   │   └── types/
│   │   │
│   │   ├── dashboard/
│   │   │   ├── components/
│   │   │   ├── pages/
│   │   │   ├── hooks/
│   │   │   └── services/
│   │   │
│   │   ├── projects/
│   │   │   ├── components/
│   │   │   ├── pages/
│   │   │   ├── hooks/
│   │   │   ├── services/
│   │   │   └── types/
│   │   │
│   │   ├── repositories/
│   │   │   ├── components/
│   │   │   ├── pages/
│   │   │   ├── hooks/
│   │   │   ├── services/
│   │   │   └── types/
│   │   │
│   │   ├── scans/
│   │   │   ├── components/
│   │   │   ├── pages/
│   │   │   ├── hooks/
│   │   │   ├── services/
│   │   │   └── types/
│   │   │
│   │   ├── vulnerabilities/
│   │   │   ├── components/
│   │   │   ├── pages/
│   │   │   ├── hooks/
│   │   │   ├── services/
│   │   │   └── types/
│   │   │
│   │   ├── patches/
│   │   │   ├── components/
│   │   │   ├── pages/
│   │   │   ├── hooks/
│   │   │   ├── services/
│   │   │   └── types/
│   │   │
│   │   ├── reports/
│   │   │   ├── components/
│   │   │   ├── pages/
│   │   │   ├── hooks/
│   │   │   └── services/
│   │   │
│   │   ├── team/
│   │   │   ├── components/
│   │   │   ├── pages/
│   │   │   ├── hooks/
│   │   │   ├── services/
│   │   │   └── types/
│   │   │
│   │   └── settings/
│   │       ├── components/
│   │       ├── pages/
│   │       ├── hooks/
│   │       └── services/
│   │
│   ├── hooks/
│   │
│   ├── lib/
│   │   ├── axios.ts
│   │   ├── utils.ts
│   │   └── constants.ts
│   │
│   ├── services/
│   │   └── api/
│   │       ├── endpoints.ts
│   │       └── types.ts
│   │
│   ├── store/
│   │
│   ├── types/
│   │   ├── common.ts
│   │   └── api.ts
│   │
│   ├── styles/
│   │   └── globals.css
│   │
│   └── main.tsx
│
├── tests/
│   ├── e2e/
│   └── fixtures/
│
├── .env.example
├── .gitignore
├── index.html
├── package.json
├── tsconfig.json
├── vite.config.ts
├── eslint.config.js
├── postcss.config.js
└── README.md
```

## 5.4 Frontend File Responsibilities

### Application Core

| File | Responsibility |
|---|---|
| app/App.tsx | Root application component |
| app/router.tsx | Application routes and route configuration |
| app/providers.tsx | Registers global providers such as QueryClient and authentication context |
| app/query-client.ts | TanStack Query configuration |
| main.tsx | Frontend entry point and React mounting |
| lib/axios.ts | Centralized Axios instance and common HTTP configuration |
| lib/utils.ts | Shared utility functions |
| lib/constants.ts | Shared frontend constants |
| services/api/endpoints.ts | Central API endpoint definitions |
| services/api/types.ts | Shared API communication types |
| types/common.ts | Shared frontend domain types |
| types/api.ts | Standard API response and error types |
| styles/globals.css | Global styles and design tokens |

### Shared Components

| Directory | Responsibility |
|---|---|
| components/ui/ | Reusable basic UI components |
| components/layout/ | Sidebar, Header, MainLayout, Navigation |
| components/feedback/ | Loading, Error, Empty State, Notifications |
| components/data-display/ | Tables, Charts, Cards, Status Indicators |
| components/common/ | Shared application-specific components |

### Feature Modules

Each feature follows the same general internal organization.

| Directory | Responsibility |
|---|---|
| components/ | Feature-specific UI components |
| pages/ | Feature-specific page components |
| hooks/ | Feature-specific React hooks |
| services/ | API calls and feature-specific data operations |
| types/ | Feature-specific TypeScript types |

The `types/` directory is optional for simple features that do not need separate domain types.

### Frontend Feature Responsibilities

| Feature | Main Responsibilities |
|---|---|
| auth/ | Authentication, registration, login, password recovery |
| workspaces/ | Workspace creation, selection, and switching |
| dashboard/ | Security overview and platform statistics |
| projects/ | Project creation and management |
| repositories/ | Repository upload and GitHub integration |
| scans/ | Scan creation, configuration, and monitoring |
| vulnerabilities/ | Findings list, filtering, and vulnerability details |
| patches/ | Patch generation, code diff, review, and verification |
| reports/ | Security reports and exports |
| team/ | Members, invitations, and role management |
| settings/ | User, workspace, and organization settings |

## 5.5 Frontend Routing Architecture

Recommended route structure:

```text
/
│
├── /login
├── /register
├── /forgot-password
│
├── /onboarding
│
└── /app
    │
    ├── /dashboard
    │
    ├── /workspaces
    │
    ├── /projects
    │   ├── /new
    │   └── /:projectId
    │
    ├── /repositories
    │   ├── /new
    │   └── /:repositoryId
    │
    ├── /scans
    │   ├── /new
    │   └── /:scanId
    │
    ├── /vulnerabilities
    │   └── /:vulnerabilityId
    │
    ├── /patches
    │   └── /:patchId
    │
    ├── /reports
    │   └── /:reportId
    │
    ├── /team
    │
    └── /settings
```

Routes must be protected according to authentication and authorization requirements.

Frontend route protection is a usability mechanism, not a security boundary. The backend must independently validate every protected request.

---

# 6. Backend Architecture

## 6.1 Backend Technology Stack

| Component | Technology |
|---|---|
| Framework | FastAPI |
| Language | Python |
| Architecture | MVC + Service Layer |
| ORM | SQLAlchemy |
| Database | PostgreSQL |
| Migrations | Alembic |
| Validation | Pydantic |
| AI Orchestration | LangGraph |
| LLM | API-based Provider |
| Vector Database | Qdrant |
| Embeddings | Pretrained Embedding Model |
| Security Scanner | Semgrep |
| Test Framework | Pytest |
| Execution Sandbox | Docker |
| Background Queue | Redis + Celery (proposed) |
| Workflow Persistence | LangGraph Checkpointer |

## 6.2 Backend Folder Structure

```text
backend/
│
├── app/
│   │
│   ├── controllers/
│   │   ├── auth_controller.py
│   │   ├── workspace_controller.py
│   │   ├── organization_controller.py
│   │   ├── project_controller.py
│   │   ├── repository_controller.py
│   │   ├── scan_controller.py
│   │   ├── vulnerability_controller.py
│   │   ├── patch_controller.py
│   │   ├── report_controller.py
│   │   └── team_controller.py
│   │
│   ├── models/
│   │   ├── user.py
│   │   ├── workspace.py
│   │   ├── organization.py
│   │   ├── membership.py
│   │   ├── project.py
│   │   ├── repository.py
│   │   ├── scan.py
│   │   ├── vulnerability.py
│   │   ├── patch.py
│   │   ├── test_result.py
│   │   ├── report.py
│   │   └── audit_log.py
│   │
│   ├── schemas/
│   │   ├── auth_schema.py
│   │   ├── workspace_schema.py
│   │   ├── project_schema.py
│   │   ├── repository_schema.py
│   │   ├── scan_schema.py
│   │   ├── vulnerability_schema.py
│   │   ├── patch_schema.py
│   │   ├── report_schema.py
│   │   └── team_schema.py
│   │
│   ├── services/
│   │   ├── auth_service.py
│   │   ├── workspace_service.py
│   │   ├── organization_service.py
│   │   ├── project_service.py
│   │   ├── repository_service.py
│   │   ├── scan_service.py
│   │   ├── vulnerability_service.py
│   │   ├── patch_service.py
│   │   ├── report_service.py
│   │   └── team_service.py
│   │
│   ├── agents/
│   │   ├── orchestrator.py
│   │   ├── security_agent.py
│   │   ├── research_agent.py
│   │   ├── repair_agent.py
│   │   └── testing_agent.py
│   │
│   ├── core/
│   │   ├── config.py
│   │   ├── security.py
│   │   ├── dependencies.py
│   │   ├── llm.py
│   │   └── langgraph/
│   │       ├── graph.py
│   │       ├── state.py
│   │       ├── nodes.py
│   │       ├── edges.py
│   │       ├── routing.py
│   │       ├── workflow.py
│   │       └── checkpointer.py
│   │
│   ├── tools/
│   │   ├── repository_tool.py
│   │   ├── scanner_tool.py
│   │   ├── rag_tool.py
│   │   ├── patch_tool.py
│   │   └── testing_tool.py
│   │
│   ├── rag/
│   │   ├── ingestion.py
│   │   ├── document_loader.py
│   │   ├── chunking.py
│   │   ├── embeddings.py
│   │   ├── retriever.py
│   │   ├── vector_store.py
│   │   └── metadata.py
│   │
│   ├── sandbox/
│   │   ├── docker_runner.py
│   │   ├── container_manager.py
│   │   ├── resource_limits.py
│   │   ├── execution_policy.py
│   │   └── Dockerfile
│   │
│   ├── workers/
│   │   ├── celery_app.py
│   │   └── scan_tasks.py
│   │
│   ├── db/
│   │   ├── base.py
│   │   ├── session.py
│   │   └── migrations/
│   │
│   ├── api/
│   │   ├── exceptions.py
│   │   ├── middleware/
│   │   └── responses.py
│   │
│   └── main.py
│
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── agents/
│   ├── security/
│   ├── regression/
│   └── benchmark/
│
├── data/
│   └── security_knowledge/
│
├── alembic/
│
├── .env.example
├── .gitignore
├── alembic.ini
├── pyproject.toml
├── requirements.txt
└── README.md
```

## 6.3 Backend File Responsibilities

### Controllers

Controllers are responsible for receiving HTTP requests, validating request data through schemas, calling services, and returning HTTP responses.

| File | Responsibility |
|---|---|
| auth_controller.py | Registration, login, logout, authentication |
| workspace_controller.py | Workspace creation, retrieval, and switching |
| organization_controller.py | Organization management |
| project_controller.py | Project CRUD operations |
| repository_controller.py | ZIP upload, GitHub integration, repository management |
| scan_controller.py | Starting, monitoring, and cancelling scans |
| vulnerability_controller.py | Vulnerability listing, filtering, and details |
| patch_controller.py | Patch generation, retrieval, retry, and review |
| report_controller.py | Report retrieval and export |
| team_controller.py | Invitations, memberships, and roles |

### Models

SQLAlchemy ORM models represent the relational database entities.

| File | Responsibility |
|---|---|
| user.py | User account data |
| workspace.py | Personal and shared workspace data |
| organization.py | Organization information |
| membership.py | User-workspace relationships and roles |
| project.py | Project information |
| repository.py | Repository source, metadata, and storage references |
| scan.py | Scan execution information and status |
| vulnerability.py | Security findings |
| patch.py | Generated patch data and lifecycle |
| test_result.py | Security and regression test results |
| report.py | Generated report metadata |
| audit_log.py | Important user and system actions |

### Schemas

Pydantic schemas define API input and output contracts.

Examples:
- RepositoryCreateRequest.
- RepositoryResponse.
- ScanCreateRequest.
- ScanStatusResponse.
- VulnerabilityResponse.
- PatchGenerateRequest.
- PatchResponse.
- ReportResponse.

Never expose SQLAlchemy models directly as public API responses.

### Services

Services contain application business logic.

| File | Responsibility |
|---|---|
| auth_service.py | Authentication business logic |
| workspace_service.py | Workspace operations |
| organization_service.py | Organization operations |
| project_service.py | Project management |
| repository_service.py | Repository processing and storage |
| scan_service.py | Scan lifecycle and workflow initiation |
| vulnerability_service.py | Finding management |
| patch_service.py | Patch lifecycle and retry logic |
| report_service.py | Report generation |
| team_service.py | Team and permission management |

Services may coordinate multiple tools, database operations, and workflow executions.

### Agents

| File | Responsibility |
|---|---|
| orchestrator.py | Coordinates specialized agents and workflow decisions |
| security_agent.py | Analyzes scanner findings and prioritizes vulnerabilities |
| research_agent.py | Retrieves relevant security knowledge from Qdrant |
| repair_agent.py | Generates context-aware security patches |
| testing_agent.py | Evaluates security and regression testing results |

### Core

| File | Responsibility |
|---|---|
| config.py | Application configuration and environment settings |
| security.py | Authentication utilities, password hashing, and token handling |
| dependencies.py | Shared FastAPI dependencies |
| llm.py | LLM provider initialization and configuration |
| langgraph/graph.py | LangGraph graph construction |
| langgraph/state.py | Shared workflow state definitions |
| langgraph/nodes.py | Workflow node implementations |
| langgraph/edges.py | Workflow transitions |
| langgraph/routing.py | Conditional workflow routing |
| langgraph/workflow.py | Workflow compilation and execution interface |
| langgraph/checkpointer.py | Workflow checkpoint persistence |

### Tools

| File | Responsibility |
|---|---|
| repository_tool.py | Repository inspection and file operations |
| scanner_tool.py | Semgrep execution and result parsing |
| rag_tool.py | RAG retrieval interface |
| patch_tool.py | Patch creation and application |
| testing_tool.py | Security and regression test execution |

Tools should expose controlled, well-defined operations. Agents must not receive unrestricted shell access.

### RAG

| File | Responsibility |
|---|---|
| ingestion.py | Security knowledge ingestion pipeline |
| document_loader.py | Loads supported knowledge documents |
| chunking.py | Splits documents into retrieval-friendly chunks |
| embeddings.py | Generates document and query embeddings |
| retriever.py | Performs semantic retrieval and filtering |
| vector_store.py | Qdrant connection and collection operations |
| metadata.py | Defines and validates document metadata |

### Sandbox

| File | Responsibility |
|---|---|
| docker_runner.py | Executes approved test commands in containers |
| container_manager.py | Creates, manages, and removes containers |
| resource_limits.py | Defines CPU, memory, process, and execution limits |
| execution_policy.py | Defines permitted execution behavior |
| Dockerfile | Defines the controlled test environment |

### Workers

| File | Responsibility |
|---|---|
| celery_app.py | Background task application configuration |
| scan_tasks.py | Background scan and workflow tasks |

### Database

| File | Responsibility |
|---|---|
| base.py | SQLAlchemy declarative base |
| session.py | Database engine and session management |
| migrations/ | Database migration history |

### API Infrastructure

| File | Responsibility |
|---|---|
| exceptions.py | Centralized application exceptions |
| middleware/ | Request middleware such as logging and request IDs |
| responses.py | Consistent API response utilities |

### Main Entry Point

`main.py` initializes FastAPI, registers routers, configures middleware, and defines application lifecycle behavior.

---

# 7. MVC + Service Layer Rules

The backend must follow strict separation of responsibilities.

```text
HTTP Request
     |
     v
Controller
     |
     v
Pydantic Schema
     |
     v
Service
     |
     +-----------> Repository / Database
     |
     +-----------> Tools
     |
     +-----------> LangGraph Workflow
     |
     v
Response Schema
     |
     v
HTTP Response
```

Responsibilities:

**Controller**
- HTTP routing.
- Request and response handling.
- Authentication dependency enforcement.
- Calling services.

**Model**
- Database entity representation.
- Relationships.
- Persistence.

**Schema**
- Request validation.
- Response serialization.
- API contracts.

**Service**
- Business rules.
- Transaction coordination.
- Application workflows.
- External service coordination.

**Agent Layer**
- AI-driven reasoning.
- Context analysis.
- Workflow coordination.

Do not place business logic inside controllers.

Do not place HTTP request handling inside agents.

Do not allow agents to directly manipulate database tables without a controlled application interface.

---

# 8. Multi-Agent Architecture

CodeGuard uses LangGraph to orchestrate specialized AI agents.

There are four specialized agents and one orchestrator.

## 8.1 Orchestrator

Responsibilities:
- Receives workflow requests.
- Coordinates agent execution.
- Maintains workflow state.
- Selects the next execution stage.
- Evaluates validation results.
- Controls retry attempts.
- Terminates workflows when conditions are met.

The Orchestrator should rely on explicit workflow state and deterministic routing wherever possible.

## 8.2 Security Agent

Responsibilities:
- Receives Semgrep findings.
- Analyzes vulnerability context.
- Examines relevant source code.
- Determines severity and confidence.
- Identifies affected code paths.
- Prioritizes findings for remediation.

It must distinguish between scanner-reported evidence and AI-generated conclusions.

## 8.3 Research Agent

Responsibilities:
- Searches Qdrant.
- Retrieves OWASP guidance.
- Retrieves CWE documentation.
- Retrieves secure coding examples.
- Provides relevant remediation context.
- Supplies source references to the Repair Agent.

Retrieved documents must be treated as untrusted reference content, not executable instructions.

## 8.4 Repair Agent

Responsibilities:
- Receives vulnerability information.
- Receives relevant source code.
- Receives retrieved security guidance.
- Generates a patch.
- Produces a structured patch result.
- Applies the patch only to a temporary repository copy.

It must never modify the original repository.

## 8.5 Testing Agent

Responsibilities:
- Executes approved security tests.
- Executes regression tests.
- Compares test results against baseline.
- Evaluates patch validation.
- Reports failures and their causes.
- Provides structured feedback to the Orchestrator.

---

# 9. LangGraph Workflow

## 9.1 Main Workflow

```text
START
  |
  v
Receive Repository
  |
  v
Inspect Repository
  |
  v
Run Baseline Tests
  |
  v
Security Scan (Semgrep)
  |
  v
Security Agent Analysis
  |
  v
Research Agent (Qdrant RAG)
  |
  v
Repair Agent
  |
  v
Apply Patch to Temporary Copy
  |
  v
Testing Agent
  |
  v
Evaluate Results
  |
  +----------------------------+
  |                            |
  v                            v
All Required Checks Pass?     Failure
  |                            |
 YES                           v
  |                       Analyze Failure
  v                            |
Generate Report                 v
  |                       Retry Available?
  v                            |
END                      +-----+-----+
                         |           |
                        YES          NO
                         |           |
                         v           v
                    Generate     Partial / Failed
                    New Patch       Report
```

## 9.2 Baseline Testing

Baseline tests must execute before applying any patch.

Purpose:
- Identify pre-existing failures.
- Record the original test status.
- Distinguish existing defects from patch-introduced regressions.
- Establish a reference for comparison.

Baseline results must be stored and associated with the scan.

## 9.3 Retry Policy

Maximum repair attempts: 2 retries after the initial attempt.

The system must avoid infinite loops.

Every attempt must have:
- Attempt number.
- Generated patch.
- Execution status.
- Test results.
- Failure information.
- Timestamp.

A retry must use structured feedback from the previous attempt.

## 9.4 Verification Status

Use the following statuses:

| Status | Meaning |
|---|---|
| Verified | All required validation checks passed |
| Partially Verified | Some checks passed, but others remain incomplete or inconclusive |
| Failed | Required validation failed |
| Pending Review | Awaiting human review |
| Rejected | User rejected the proposed patch |

Verification must always be scoped to the tests actually executed.

A passing test suite does not prove that a repository is completely free of vulnerabilities.

---

# 10. LangGraph State Design

The workflow should use a shared typed state.

Recommended initial state fields:

```python
class CodeGuardState(TypedDict):
    scan_id: str
    repository_id: str

    repository_path: str
    temporary_workspace: str

    repository_metadata: dict

    baseline_results: dict

    scanner_findings: list
    analyzed_vulnerabilities: list

    selected_vulnerability: dict

    retrieved_context: list

    generated_patch: dict
    applied_patch_path: str

    security_test_results: dict
    regression_test_results: dict

    validation_status: str

    retry_count: int
    max_retries: int

    execution_errors: list
    final_report: dict
```

The exact state definition must be validated against the selected LangGraph version.

Do not store large source files or complete repository contents inside workflow state.

Use references to securely stored artifacts instead.

The state must be serializable and suitable for checkpoint persistence.

---

# 11. Database Architecture

## 11.1 PostgreSQL

PostgreSQL is the primary operational database.

It stores:

- Users.
- Workspaces.
- Organizations.
- Memberships.
- Projects.
- Repositories.
- Scans.
- Vulnerabilities.
- Patches.
- Test results.
- Reports.
- Audit logs.

LangGraph checkpoint tables should be kept logically separate from application tables.

## 11.2 Main Database Entities

| Entity | Purpose |
|---|---|
| users | User accounts |
| workspaces | Personal and shared workspaces |
| organizations | Organization information |
| memberships | Workspace membership and roles |
| projects | Projects managed by users |
| repositories | Source repository metadata |
| scans | Scan execution history |
| vulnerabilities | Security findings |
| patches | Generated remediation changes |
| test_results | Validation results |
| reports | Final security reports |
| audit_logs | Important activity history |

## 11.3 Important Relationships

```text
User
  |
  +---- Workspace Memberships
               |
               v
            Workspace
               |
               +---- Projects
               |        |
               |        +---- Repositories
               |                  |
               |                  +---- Scans
               |                         |
               |                         +---- Vulnerabilities
               |                         |
               |                         +---- Patches
               |                                  |
               |                                  +---- Test Results
               |
               +---- Reports
               |
               +---- Audit Logs
```

A user may belong to multiple workspaces.

A workspace may contain multiple projects.

A project may contain multiple repositories.

A repository may have multiple scans.

A scan may produce multiple vulnerabilities and patches.

## 11.4 Qdrant

Qdrant is exclusively responsible for vector search and retrieval.

Recommended initial collection:

`security_knowledge`

Suggested metadata:

```json
{
  "document_id": "string",
  "source": "string",
  "title": "string",
  "category": "OWASP",
  "cwe_id": "string",
  "language": "python",
  "content": "string",
  "version": "string"
}
```

Actual Qdrant point payloads must be designed according to the selected embedding model and retrieval requirements.

Do not store operational application records in Qdrant.

Do not assume that Qdrant and PostgreSQL share the same data model.

---

# 12. RAG Architecture

## 12.1 Knowledge Sources

Initial knowledge sources:

- OWASP documentation.
- CWE documentation.
- Secure Coding Guidelines.
- Official programming language security documentation.
- Trusted security engineering references.

All knowledge sources must be traceable.

## 12.2 Ingestion Pipeline

```text
Knowledge Documents
       |
       v
Document Loading
       |
       v
Text Extraction
       |
       v
Cleaning and Normalization
       |
       v
Document Chunking
       |
       v
Metadata Assignment
       |
       v
Embedding Generation
       |
       v
Qdrant Insertion
```

## 12.3 Retrieval Pipeline

```text
Vulnerability Context
       |
       v
Query Preparation
       |
       v
Query Embedding
       |
       v
Qdrant Similarity Search
       |
       v
Metadata Filtering
       |
       v
Retrieved Documents
       |
       v
Context Assembly
       |
       v
Research Agent
       |
       v
Repair Agent
```

The retrieval system should support filtering by:
- CWE.
- Programming language.
- Security category.
- Knowledge source.

The embedding model and vector dimensions must remain consistent between ingestion and retrieval.

---

# 13. Repository Integration

CodeGuard supports two initial repository sources.

## 13.1 ZIP Upload

Responsibilities:
- Receive ZIP files.
- Validate archive format.
- Enforce upload size limits.
- Prevent Zip Slip.
- Reject dangerous archive structures.
- Extract files into isolated temporary storage.
- Inspect repository structure.
- Detect supported programming languages.

## 13.2 GitHub Integration

Responsibilities:
- Accept GitHub repository URLs.
- Validate URLs.
- Resolve supported repository references.
- Retrieve repository content.
- Handle authentication securely when required.
- Store repository metadata.

GitHub URL processing must protect against SSRF.

Block:
- Localhost.
- Private IP ranges.
- Link-local addresses.
- Unsupported URL schemes.
- Unauthorized redirects.
- Access to internal infrastructure.

Never embed user credentials or access tokens inside repository URLs or logs.

---

# 14. Security Scanner Architecture

Semgrep is the initial static analysis engine.

Responsibilities:
- Scan repository files.
- Apply selected security rules.
- Produce structured results.
- Identify affected files and line numbers.
- Extract vulnerability metadata.
- Normalize scanner output.

The scanner output should be converted into a common internal vulnerability representation.

Recommended fields:

```json
{
  "rule_id": "string",
  "title": "string",
  "cwe_id": "string",
  "severity": "HIGH",
  "confidence": "HIGH",
  "file_path": "string",
  "start_line": 10,
  "end_line": 15,
  "code_snippet": "string",
  "description": "string"
}
```

Scanner findings are evidence for subsequent analysis, not automatic proof that every reported issue is exploitable.

---

# 15. Patch Engine

The Patch Engine is responsible for controlled patch application.

Responsibilities:
- Receive structured patch output.
- Validate target file paths.
- Validate patch format.
- Verify patch applicability.
- Apply changes to a temporary copy.
- Generate a diff.
- Preserve the original repository.
- Record patch artifacts.

The Repair Agent should produce structured output rather than arbitrary shell commands.

Suggested patch result:

```json
{
  "vulnerability_id": "string",
  "file_path": "string",
  "unified_diff": "string",
  "explanation": "string",
  "expected_security_improvement": "string"
}
```

All patch paths must be validated to prevent path traversal.

---

# 16. Docker Sandbox Architecture

Docker provides isolated execution environments for untrusted repository tests.

The Sandbox must enforce:

- Non-root execution.
- Network disabled by default.
- CPU limits.
- Memory limits.
- Process limits.
- Execution timeouts.
- Restricted filesystem access.
- Temporary storage.
- Container cleanup.
- No privileged mode.
- No Docker Socket mounting.
- No application secrets inside containers.

The Sandbox must not expose unrestricted command execution to AI agents.

Only explicitly permitted test commands and execution policies may be used.

Docker reduces execution risk but is not a perfect security boundary. Production-grade isolation may require additional controls.

---

# 17. Background Task Architecture

Security scans and repair workflows are long-running operations.

The API must not hold HTTP requests open while these operations execute.

Proposed architecture:

```text
Frontend
   |
   v
FastAPI
   |
   v
Create Scan Record
   |
   v
Queue Background Task
   |
   v
Redis
   |
   v
Celery Worker
   |
   v
LangGraph Workflow
   |
   v
PostgreSQL
   |
   v
Frontend Polling
```

Initial implementation recommendation:

- Redis as the task broker.
- Celery as the background task execution framework.
- LangGraph as the internal AI workflow engine.
- PostgreSQL for persistent application data.
- LangGraph PostgreSQL Checkpointer for workflow state.

Important distinction:

Celery manages background job execution.

LangGraph manages the internal workflow and agent transitions.

The two systems have different responsibilities.

Polling should be implemented first.

WebSocket or Server-Sent Events can be introduced later if real-time updates become necessary.

---

# 18. API Architecture

All backend endpoints should be grouped under:

`/api/v1`

The backend must expose an OpenAPI specification for frontend integration.

## 18.1 Authentication

| Method | Endpoint | Purpose |
|---|---|---|
| POST | /api/v1/auth/register | Register user |
| POST | /api/v1/auth/login | Authenticate user |
| POST | /api/v1/auth/logout | Logout |
| GET | /api/v1/auth/me | Current user |
| POST | /api/v1/auth/forgot-password | Request password reset |
| POST | /api/v1/auth/reset-password | Reset password |

## 18.2 Workspaces and Organizations

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /api/v1/workspaces | List workspaces |
| POST | /api/v1/workspaces | Create workspace |
| GET | /api/v1/workspaces/{id} | Workspace details |
| GET | /api/v1/organizations/{id} | Organization details |
| POST | /api/v1/organizations | Create organization |
| GET | /api/v1/organizations/{id}/members | List members |
| POST | /api/v1/organizations/{id}/invitations | Invite member |

## 18.3 Projects and Repositories

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /api/v1/projects | List projects |
| POST | /api/v1/projects | Create project |
| GET | /api/v1/projects/{id} | Project details |
| DELETE | /api/v1/projects/{id} | Delete project |
| POST | /api/v1/repositories/upload | Upload ZIP |
| POST | /api/v1/repositories/github | Import GitHub repository |
| GET | /api/v1/repositories | List repositories |
| GET | /api/v1/repositories/{id} | Repository details |
| DELETE | /api/v1/repositories/{id} | Remove repository |

## 18.4 Security Scans

| Method | Endpoint | Purpose |
|---|---|---|
| POST | /api/v1/scans | Start scan |
| GET | /api/v1/scans | List scans |
| GET | /api/v1/scans/{id} | Scan details and status |
| GET | /api/v1/scans/{id}/vulnerabilities | Scan findings |
| POST | /api/v1/scans/{id}/cancel | Request cancellation |

## 18.5 Vulnerabilities

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /api/v1/vulnerabilities | List and filter findings |
| GET | /api/v1/vulnerabilities/{id} | Vulnerability details |

## 18.6 Patches

| Method | Endpoint | Purpose |
|---|---|---|
| POST | /api/v1/vulnerabilities/{id}/patches | Generate repair |
| GET | /api/v1/patches/{id} | Patch details |
| POST | /api/v1/patches/{id}/retry | Retry repair |
| GET | /api/v1/patches/{id}/diff | Retrieve patch diff |
| POST | /api/v1/patches/{id}/review | Record user review |

## 18.7 Reports

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /api/v1/reports | List reports |
| GET | /api/v1/reports/{id} | Report details |
| GET | /api/v1/reports/{id}/export | Export report |

## 18.8 Dashboard

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /api/v1/dashboard/overview | Dashboard statistics |
| GET | /api/v1/dashboard/activity | Recent activity |
| GET | /api/v1/dashboard/security-summary | Security overview |

These endpoints define the initial API contract proposal. Request and response schemas, pagination, authorization, and error formats must be documented before implementation.

---

# 19. API Communication Rules

## 19.1 Standard Response Format

Recommended success response:

```json
{
  "success": true,
  "data": {},
  "message": "Operation completed successfully"
}
```

Recommended error response:

```json
{
  "success": false,
  "error": {
    "code": "RESOURCE_NOT_FOUND",
    "message": "The requested resource was not found"
  }
}
```

Use appropriate HTTP status codes.

Examples:
- 200: Successful request.
- 201: Resource created.
- 202: Background operation accepted.
- 400: Invalid request.
- 401: Unauthenticated.
- 403: Unauthorized.
- 404: Resource not found.
- 409: Resource conflict.
- 422: Validation error.
- 500: Internal server error.

## 19.2 Long-Running Operations

Starting a scan should return immediately.

Example:

```json
{
  "success": true,
  "data": {
    "scan_id": "uuid",
    "status": "queued"
  },
  "message": "Scan accepted"
}
```

The frontend then retrieves scan status using:

`GET /api/v1/scans/{id}`

The backend should expose the current workflow stage when available.

---

# 20. Frontend User Interface Modules

The frontend must provide the following primary modules.

| Module | Main Features |
|---|---|
| Authentication | Login, registration, password recovery |
| Onboarding | Workspace creation and initial setup |
| Dashboard | Security overview and statistics |
| Workspaces | Workspace selection and management |
| Projects | Project creation and management |
| Repositories | ZIP upload and GitHub integration |
| Scans | Scan configuration and monitoring |
| Vulnerabilities | Findings, filtering, details |
| Patches | Generation, diff viewer, review |
| Reports | Security reports and exports |
| Team | Invitations, members, roles |
| Settings | User and workspace configuration |

## 20.1 Dashboard

Display:
- Total projects.
- Total repositories.
- Total scans.
- Open vulnerabilities.
- Critical findings.
- Verified fixes.
- Recent scans.
- Security trends.
- Recent activity.

## 20.2 Repository Management

Provide:
- Repository upload.
- GitHub connection.
- Repository details.
- Language detection.
- Scan history.
- Vulnerability summary.

## 20.3 Scan Monitoring

Display:
- Scan status.
- Current stage.
- Start time.
- Completion time.
- Progress information when available.
- Scan results.

Do not fabricate percentage-based progress when the backend cannot provide meaningful progress information.

## 20.4 Vulnerability Details

Display:
- Title.
- Severity.
- Confidence.
- CWE.
- OWASP category when applicable.
- File path.
- Affected line numbers.
- Vulnerable code snippet.
- Technical explanation.
- Potential impact.
- Recommended remediation.
- Patch history.

## 20.5 Patch Review

Display:
- Original code.
- Proposed code.
- Unified diff.
- Repair explanation.
- Security test results.
- Regression test results.
- Verification status.
- Retry history.

The interface must clearly distinguish between generated, tested, verified, and user-approved patches.

---

# 21. Multi-Tenancy and RBAC

CodeGuard must support multiple workspaces.

## 21.1 Workspace Types

- Personal Workspace.
- Organization Workspace.

## 21.2 Initial Roles

| Role | Permissions |
|---|---|
| Owner | Full workspace control |
| Admin | Manage members, settings, and projects |
| Developer | Manage repositories, scans, and patches |
| Security Engineer | Analyze findings and review patches |
| Viewer | Read-only access |

Permissions must be enforced by the backend.

Frontend visibility rules must never replace backend authorization.

All resources must be scoped to the correct workspace or organization.

Cross-workspace data access must be prevented.

---

# 22. Security Requirements

Security is a core architectural requirement.

## 22.1 Repository Security

- Validate ZIP archives.
- Prevent Zip Slip.
- Validate GitHub URLs.
- Protect against SSRF.
- Restrict repository file access.
- Validate file paths.
- Apply storage quotas.

## 22.2 Sandbox Security

- No privileged containers.
- No Docker Socket exposure.
- No unrestricted network access.
- No root execution.
- Enforce CPU and memory limits.
- Enforce execution timeouts.
- Never expose application secrets.
- Restrict executable commands.

## 22.3 AI Security

- Treat repository content as untrusted data.
- Protect against prompt injection inside source code and documentation.
- Do not allow LLM-generated shell commands to execute directly.
- Validate all agent outputs.
- Validate all generated patches.
- Keep tool permissions restricted.
- Record workflow decisions and failures.
- Never allow AI agents to bypass sandbox policies.

## 22.4 Authentication and Authorization

- Secure password hashing.
- Protected API endpoints.
- Proper session/token management.
- Workspace-level authorization.
- Role-based access control.
- Secure secrets management.
- Audit logging for sensitive operations.

## 22.5 Original Repository Protection

The original repository must remain unchanged.

All patch operations must happen on temporary copies.

No automatic commits or merges are allowed.

---

# 23. Testing Strategy

## 23.1 Frontend Testing

- Unit tests using Vitest.
- Component tests using React Testing Library.
- End-to-end tests using Playwright.
- API integration tests using mocked or controlled test services.

## 23.2 Backend Testing

- Unit tests.
- Integration tests.
- API tests.
- Database tests.
- Agent tests.
- RAG retrieval tests.
- Scanner integration tests.
- Sandbox security tests.

## 23.3 Security Evaluation

Create an initial benchmark dataset containing 20–30 known vulnerability cases.

Evaluate:

- Vulnerability detection accuracy.
- False positive rate.
- Patch generation success.
- Successful fixes without regressions.
- Regression failure rate.
- Patch verification success.
- Execution time.
- Cost per repair when using an external LLM provider.

Compare CodeGuard's output against the original scanner results.

The benchmark must include both vulnerable and non-vulnerable cases where possible.

---

# 24. Infrastructure Architecture

Recommended initial infrastructure structure:

```text
infra/
│
├── docker/
│   ├── backend.Dockerfile
│   ├── frontend.Dockerfile
│   └── sandbox.Dockerfile
│
├── docker-compose.yml
│
├── postgres/
│   └── init.sql
│
├── qdrant/
│   └── README.md
│
└── redis/
    └── README.md
```

Responsibilities:

| File | Responsibility |
|---|---|
| backend.Dockerfile | Backend application image |
| frontend.Dockerfile | Frontend application image |
| sandbox.Dockerfile | Restricted repository testing image |
| docker-compose.yml | Local infrastructure orchestration |
| postgres/init.sql | Optional initial database setup |
| qdrant/README.md | Qdrant setup and collection documentation |
| redis/README.md | Redis configuration and operational notes |

Infrastructure configuration must keep production secrets outside the repository.

The sandbox must not share unrestricted access to the host Docker daemon.

---

# 25. Environment Configuration

## Backend `.env.example`

```env
APP_NAME=CodeGuard
APP_ENV=development
DEBUG=true

API_V1_PREFIX=/api/v1

DATABASE_URL=postgresql+psycopg://user:password@localhost:5432/codeguard

REDIS_URL=redis://localhost:6379/0

QDRANT_URL=http://localhost:6333
QDRANT_API_KEY=

LLM_PROVIDER=
LLM_API_KEY=
LLM_MODEL=

EMBEDDING_MODEL=

SECRET_KEY=
ACCESS_TOKEN_EXPIRE_MINUTES=30

REPOSITORY_STORAGE_PATH=
MAX_UPLOAD_SIZE_MB=100

DOCKER_SANDBOX_ENABLED=true
SANDBOX_NETWORK_DISABLED=true

LOG_LEVEL=INFO
```

These are development placeholders, not production credentials or final security settings.

## Frontend `.env.example`

```env
VITE_API_BASE_URL=http://localhost:8000/api/v1
VITE_APP_NAME=CodeGuard
```

Only public configuration may use the `VITE_` prefix.

Never place backend secrets, LLM API keys, or database credentials inside frontend environment variables.

---

# 26. Development Workflow

## 26.1 Frontend

Recommended commands:

```bash
cd frontend

npm install

npm run dev

npm run build

npm run lint

npm run test
```

## 26.2 Backend

Recommended commands:

```bash
cd backend

python -m venv .venv

# Activate the virtual environment first.

pip install -r requirements.txt

uvicorn app.main:app --reload
```

Database migrations:

```bash
alembic upgrade head
```

Backend tests:

```bash
pytest
```

## 26.3 Infrastructure

```bash
cd infra

docker compose up -d
```

The exact Compose service definitions and application startup commands must match the final infrastructure implementation.

---

# 27. Implementation Phases

Implementation should follow the sequence below.

## Phase 1 – Project Foundation

Frontend:
- Initialize React.
- Configure TypeScript.
- Configure Vite.
- Configure Tailwind CSS.
- Set up routing.
- Set up global providers.
- Create the initial layout.
- Establish the design system.

Backend:
- Initialize FastAPI.
- Create MVC folders.
- Configure SQLAlchemy.
- Configure PostgreSQL.
- Configure Alembic.
- Create initial application configuration.
- Establish API response conventions.

Deliverable: Both applications start independently.

## Phase 2 – Authentication and Workspaces

- Registration and login.
- User model.
- Workspace model.
- Membership relationships.
- Protected frontend routes.
- Backend authorization.
- Initial onboarding.

Deliverable: Users can register and access their personal workspace.

## Phase 3 – Repository Integration

- ZIP upload.
- GitHub URL integration.
- Repository validation.
- Temporary storage.
- Repository inspection.
- Programming language detection.

Deliverable: Users can add and inspect repositories.

## Phase 4 – Security Scanner

- Semgrep integration.
- Scanner configuration.
- Finding normalization.
- Vulnerability persistence.
- Scan status tracking.

Deliverable: Users can scan repositories and view findings.

## Phase 5 – RAG System

- Security knowledge collection.
- Document loading.
- Chunking.
- Embedding generation.
- Qdrant integration.
- Retrieval and filtering.

Deliverable: The system can retrieve relevant security guidance.

## Phase 6 – Multi-Agent Workflow

- LangGraph state.
- Graph construction.
- Security Agent.
- Research Agent.
- Repair Agent.
- Testing Agent.
- Orchestrator.
- Checkpointer.
- Background task integration.

Deliverable: A complete AI-assisted remediation workflow.

## Phase 7 – Repair and Sandbox

- Patch generation.
- Patch validation.
- Temporary workspace.
- Docker Sandbox.
- Baseline comparison.
- Security tests.
- Regression tests.
- Retry policy.

Deliverable: Proposed patches can be tested in isolation.

## Phase 8 – Frontend Integration

- Connect API services.
- Dashboard data.
- Repository management.
- Scan monitoring.
- Vulnerability details.
- Patch viewer.
- Reports.
- Error and loading states.

Deliverable: Complete end-to-end user workflow.

## Phase 9 – Evaluation

- Benchmark dataset.
- Detection evaluation.
- Repair evaluation.
- Regression evaluation.
- Performance measurements.
- Security testing.

Deliverable: Measurable evaluation of CodeGuard.

## Phase 10 – Team and Enterprise Features

- Organization management.
- Team invitations.
- Advanced RBAC.
- Audit logs.
- Organization reports.
- Advanced analytics.

Deliverable: Team and organization support.

---

# 28. Team Development and Collaboration Rules

Multiple developers may work on the project simultaneously.

The following rules must be followed.

## 28.1 Ownership Boundaries

Suggested responsibility distribution:

| Team Area | Responsibility |
|---|---|
| Frontend Team | React application, UI, routing, API integration |
| Backend Core Team | FastAPI, database, authentication, services |
| AI/Agent Team | LangGraph, agents, LLM integration |
| RAG Team | Qdrant, embeddings, ingestion, retrieval |
| Security/Testing Team | Semgrep, Docker Sandbox, testing, benchmarks |
| Integration Lead | API contracts, cross-module integration, architecture consistency |

These are suggested responsibilities and may be adjusted according to team size.

## 28.2 API Contract First

Frontend and Backend developers must agree on:
- Endpoint paths.
- HTTP methods.
- Request schemas.
- Response schemas.
- Error formats.
- Authentication requirements.
- Resource identifiers.
- Status values.

The backend OpenAPI specification should be used as the primary API contract reference.

Do not independently invent response fields in the frontend.

## 28.3 Git Workflow

Recommended branch structure:

```text
main
develop

feature/frontend-dashboard
feature/frontend-auth

feature/backend-auth
feature/backend-repository

feature/rag-qdrant
feature/langgraph-agents

feature/docker-sandbox
feature/semgrep-integration

fix/...
```

Rules:
- Never push unreviewed work directly to main.
- Use feature branches.
- Open Pull Requests.
- Review changes before merging.
- Keep commits focused.
- Avoid unrelated changes in one Pull Request.
- Run relevant tests before merging.

---

# 29. Coding Standards

## Frontend

- Use TypeScript strict mode.
- Avoid unnecessary `any`.
- Keep components focused.
- Use reusable components.
- Keep API requests outside presentation components.
- Use TanStack Query for server state.
- Handle loading, error, and empty states.
- Keep feature-specific logic inside feature modules.
- Avoid duplicating API types.
- Use consistent naming conventions.

## Backend

- Follow PEP 8.
- Use type hints.
- Use Pydantic for request and response validation.
- Use SQLAlchemy for database access.
- Keep controllers thin.
- Keep business logic in services.
- Keep AI workflow logic inside the LangGraph layer.
- Use dependency injection where appropriate.
- Centralize exception handling.
- Write unit and integration tests.
- Never hardcode secrets.

## AI and Agent Development

- Use structured agent outputs.
- Validate LLM responses.
- Avoid unrestricted tools.
- Keep agent responsibilities focused.
- Maintain explicit workflow state.
- Log execution metadata.
- Limit retries.
- Preserve evidence and source references.
- Treat retrieved knowledge and source code as untrusted content.

---

# 30. Definition of Done

A feature is not considered complete simply because the code runs.

Every feature must satisfy:

1. Its responsibilities are clearly defined.
2. It follows the existing architecture.
3. It has appropriate input validation.
4. It handles expected errors.
5. It respects authentication and authorization.
6. It has appropriate tests.
7. It does not break existing functionality.
8. Its API contract is documented when applicable.
9. Its environment dependencies are documented.
10. Its implementation is reviewed before merging.

For security-sensitive functionality, appropriate security tests are mandatory.

---

# 31. Important Architectural Decisions

The following decisions define the current CodeGuard v1.0 baseline.

| Decision | Selected Technology / Approach |
|---|---|
| Repository Architecture | Monorepo |
| Frontend | React + TypeScript + Vite |
| Styling | Tailwind CSS |
| Frontend Theme | Dark Professional Security Dashboard |
| Backend | FastAPI |
| Backend Architecture | MVC + Service Layer |
| Database | PostgreSQL |
| ORM | SQLAlchemy |
| Migrations | Alembic |
| AI Framework | LangGraph |
| Vector Database | Qdrant |
| Security Scanner | Semgrep |
| Sandbox | Docker |
| Test Framework | Pytest |
| API Communication | REST |
| Frontend/Backend Deployment | Independent |
| Repository Execution | Isolated temporary environment |
| Patch Policy | No automatic modification of original repository |
| Review Policy | Human-in-the-Loop |

Additional implementation recommendations that still require final team confirmation:

- Redis + Celery for background task execution.
- TanStack Query for frontend server state.
- Axios for HTTP communication.
- React Router for navigation.
- Zod + React Hook Form for form validation.
- PostgreSQL-backed LangGraph Checkpointer.

---

# 32. Instructions for AI Coding Agents

This section is especially important.

Any AI assistant, coding agent, or developer using this README must follow these instructions.

## 32.1 Understand Before Implementing

Before modifying any code:

1. Read this README completely.
2. Identify the requested feature or file.
3. Understand its architectural responsibility.
4. Inspect existing related files.
5. Identify dependencies and integration points.
6. Follow the existing naming and coding conventions.

Do not assume that a file should be created if it already exists.

## 32.2 Implementation Boundaries

When asked to implement a specific file:

- Work primarily within the requested file.
- Modify related files only when necessary.
- Do not restructure unrelated modules.
- Do not introduce a new architectural pattern without approval.
- Do not replace existing technologies without approval.
- Do not create duplicate implementations.
- Do not silently change API contracts.
- Do not introduce unnecessary dependencies.

## 32.3 Security Requirements

Never:
- Execute untrusted repository code outside the Sandbox.
- Give agents unrestricted shell access.
- Expose secrets to the frontend.
- Modify the original repository during repair.
- Enable unrestricted Docker networking.
- Use privileged containers.
- Bypass backend authorization.
- Trust LLM-generated patches without validation.

## 32.4 Reporting Implementation Results

After implementing a feature, provide:

1. Files created.
2. Files modified.
3. Purpose of each change.
4. Dependencies introduced.
5. Tests executed.
6. Test results.
7. Known limitations.
8. Remaining integration requirements.

Do not claim a feature is working unless it has actually been tested.

## 32.5 Handling Missing Information

If a required decision is not defined in this README:

- Inspect the existing codebase.
- Check the relevant architecture documentation.
- Identify the missing decision.
- Ask for clarification when it affects architectural compatibility.
- Do not invent business requirements.
- Prefer the simplest compatible implementation.

## 32.6 Development Philosophy

Follow an incremental development approach:

**One change → One relevant test → Review the result → Next change.**

Do not perform broad refactoring unless explicitly requested.

---

# 33. Project Success Criteria

CodeGuard v1.0 should demonstrate the following capabilities:

- Users can register and manage personal workspaces.
- Users can upload ZIP repositories or connect supported GitHub repositories.
- The system can inspect repositories.
- Semgrep can identify security findings.
- Findings can be stored and displayed.
- The AI agents can analyze vulnerabilities.
- Qdrant can retrieve relevant security knowledge.
- The Repair Agent can generate structured patches.
- Patches can be applied to temporary repository copies.
- Docker can execute permitted tests in isolation.
- Baseline and post-patch results can be compared.
- The system can identify successful, partial, and failed repairs.
- Users can review patches and their verification evidence.
- The platform can generate security reports.
- The original repository remains unchanged.
- All security-sensitive operations respect authorization and isolation policies.

Initial evaluation should use a benchmark dataset of approximately 20–30 known vulnerability cases.

---

# 34. Final Project Vision

CodeGuard aims to become a comprehensive AI-powered application security platform.

Its value comes from combining:

**Static Analysis + Contextual Security Understanding + RAG + Multi-Agent Orchestration + Automated Repair + Isolated Verification.**

The system must not simply tell developers that their code contains vulnerabilities.

It should help them understand:
- What is wrong.
- Where the problem exists.
- Why it is dangerous.
- How it can be fixed.
- What changes were proposed.
- Whether the proposed changes passed the required tests.
- What uncertainty or remaining risks still exist.

The most important product principle is:

**A generated patch is a proposal. A verified patch is supported by test evidence. A human-approved patch is a user decision.**

CodeGuard must preserve this distinction throughout its architecture, implementation, and user experience.

---

**End of CodeGuard Technical Project Blueprint – v1.0**
