# CodeGuard — Frontend Architecture Specification

**Version:** 1.0  
**Status:** Proposed architecture specification  
**Application:** `frontend/`  
**Stack:** React + TypeScript + Vite + Tailwind CSS

## 1. Purpose

This document defines the frontend structure, responsibilities, user experience direction, feature boundaries, API integration expectations, and implementation conventions for CodeGuard.

The frontend is an independent client application. It communicates with the backend exclusively through documented HTTP APIs (and a future real-time channel only if introduced deliberately).

This is a specification, not an implementation. It does not prescribe component code or generate application logic.

## 2. Product and UX goals

The interface must help users:
- Understand the security posture of their projects.
- Add and manage repositories.
- Start scans and understand their progress.
- Investigate vulnerabilities with enough evidence to make decisions.
- Review proposed patches before using them.
- Understand exactly which validation steps passed, failed, or were not run.
- Access reports and historical scan results.

### Design direction

**Dark Professional Security Dashboard**

The visual language should feel:
- Professional, technical, and trustworthy.
- Information-dense without being visually noisy.
- Consistent across dashboard, findings, patch review, and reports.
- Accessible, with clear contrast and keyboard navigation.

Use Tailwind CSS as the styling foundation. Define design tokens for colors, spacing, typography, radii, borders, shadows, and semantic states. Avoid scattering arbitrary color values throughout feature components.

Suggested semantic states:
- Critical / High / Medium / Low / Informational severity.
- Queued / Running / Completed / Failed / Cancelled workflow states.
- Verified / Partially verified / Failed / Unverified patch states.

Color must never be the only way to communicate severity or status; include text labels and accessible semantics.

## 3. Technology and architectural decisions

| Concern | Decision |
|---|---|
| UI framework | React |
| Language | TypeScript |
| Build/dev server | Vite |
| Styling | Tailwind CSS |
| Application structure | Feature-oriented modules |
| Routing | Client-side router, selected during implementation |
| Server state | API-backed query/cache layer, selected during implementation |
| Local UI state | React state and feature-level state |
| API communication | Centralized typed API client |
| Validation | Typed request handling and form validation approach selected during implementation |
| Testing | Component, feature, and end-to-end tests; exact libraries selected during setup |

Do not introduce a global state library by default. Add one only if demonstrated cross-feature state complexity requires it.

## 4. Application boundaries

The frontend owns:
- Rendering and interaction.
- Navigation and route protection at the presentation level.
- Form state and client-side input feedback.
- API request orchestration.
- Loading, empty, error, and progress states.
- Visualization of findings, diffs, test results, and reports.
- User confirmation before sensitive actions.

The frontend does not own:
- Security scanning logic.
- Vulnerability classification as authoritative backend data.
- Agent orchestration.
- Patch generation or patch application.
- Sandbox execution.
- Authorization decisions.
- Durable business records.

The backend remains authoritative for identity, permissions, scan state, finding data, patch status, and report data.

## 5. Proposed frontend folder structure

```text
frontend/
├── public/
└── src/
    ├── app/
    │   ├── routing/
    │   ├── providers/
    │   └── config/
    ├── assets/
    ├── components/
    │   ├── common/
    │   ├── layout/
    │   └── ui/
    ├── features/
    │   ├── auth/
    │   ├── dashboard/
    │   ├── projects/
    │   ├── repositories/
    │   ├── scans/
    │   ├── findings/
    │   ├── patches/
    │   ├── reports/
    │   └── settings/
    ├── hooks/
    ├── lib/
    ├── services/
    ├── types/
    └── utils/
```

### Directory and file responsibilities

| Path | Responsibility |
|---|---|
| `public/` | Static files served directly without module imports |
| `src/app/` | Application composition and bootstrap-level concerns |
| `app/routing/` | Route definitions, layouts, and route guards |
| `app/providers/` | App-wide providers such as query/cache, theme, and authentication context |
| `app/config/` | Frontend environment configuration and app-level constants |
| `assets/` | Imported images, icons, fonts, and other static assets |
| `components/common/` | Reusable business-neutral components used across features |
| `components/layout/` | Sidebar, top bar, page shell, breadcrumbs, and responsive layouts |
| `components/ui/` | Design-system primitives such as buttons, inputs, dialogs, badges, tabs, and tables |
| `features/auth/` | Sign-in, sign-out, session display, and authentication-related UI |
| `features/dashboard/` | Security overview, summary metrics, recent scans, and activity |
| `features/projects/` | Project list, creation, selection, and project details |
| `features/repositories/` | ZIP upload, Git URL intake, repository metadata, and repository status |
| `features/scans/` | Scan creation, scan history, progress, and scan detail views |
| `features/findings/` | Finding lists, filters, detail view, evidence, and severity display |
| `features/patches/` | Patch request flow, diff review, validation results, and export actions |
| `features/reports/` | Report summary, detailed report sections, and export/download UI |
| `features/settings/` | Profile, workspace, and application settings |
| `hooks/` | Shared reusable React hooks |
| `lib/` | Configured third-party clients and library adapters |
| `services/` | Typed backend API client and endpoint modules |
| `types/` | Shared frontend and API contract types |
| `utils/` | Small pure utility functions |

Feature-specific components, hooks, and types should remain inside their feature folder unless they are genuinely reused by multiple features.

## 6. Main screens and expected responsibilities

### 6.1 Application shell
- Sidebar navigation.
- Header with current workspace/project context.
- Breadcrumbs where useful.
- Main content area.
- Responsive behavior for smaller screens.
- Consistent loading and error presentation.

### 6.2 Dashboard
- Project/repository count.
- Scan activity and recent scans.
- Finding totals grouped by severity.
- Patch outcomes grouped by verification status.
- Clear links to the underlying records.
- Avoid implying that aggregate counts are real-time unless the API provides current data.

### 6.3 Projects
- List projects available to the current user.
- Create/select a project.
- Show project-level repositories and recent activity.
- Respect backend authorization boundaries.

### 6.4 Repository intake
Support:
- ZIP upload.
- Git repository URL submission.

Show:
- Upload/registration progress.
- Validation errors.
- Repository processing status.
- Clear explanation when a repository is rejected.

Do not expose local filesystem paths or internal infrastructure details unnecessarily.

### 6.5 Scans
- Start a scan for a selected repository.
- Display scan ID and lifecycle status.
- Show progress only when supported by backend events/data.
- Provide a refresh/retry navigation pattern.
- Support polling in the initial version.
- Display timestamps and failure reasons.

### 6.6 Findings
- Table/list of findings.
- Filters for severity, category, status, and rule where supported.
- Finding detail view with title, description, severity, file path, line range, scanner rule, evidence, and references.
- Link each finding to its parent scan and repository.
- Clearly distinguish scanner evidence from AI-generated interpretation.

### 6.7 Patch review
- Request a patch for a finding.
- Display patch lifecycle status.
- Show a readable unified diff with additions and deletions.
- Show AI explanation separately from the actual diff.
- Display baseline and post-patch test outcomes.
- Require explicit user action before exporting/downloading a patch.
- Never present an automatic merge action in v1.

### 6.8 Reports
- Scan summary.
- Findings grouped by severity.
- Remediation status.
- Patch validation results.
- Tests executed and tests skipped.
- Known limitations and unresolved findings.
- Export/download affordance only when supported by the API.

### 6.9 Settings
- User/workspace settings as supported by backend capabilities.
- Do not design unsupported administrative functions as if they already exist.

## 7. User flows

### Flow A — Add a repository
1. User navigates to a project.
2. User selects ZIP upload or Git URL.
3. Frontend validates basic form input.
4. Frontend submits to the repository API.
5. UI displays upload/registration progress and backend validation result.
6. On success, navigate to repository details.

### Flow B — Start a scan
1. User opens a repository.
2. User selects Start Scan.
3. Confirmation explains that scanning may take time.
4. Frontend submits the request.
5. Backend returns a scan identifier.
6. Frontend navigates to scan progress/details.
7. Frontend polls the scan status endpoint until a terminal state or user leaves the page.
8. Completed scans expose findings.

### Flow C — Investigate a finding
1. User opens findings for a scan.
2. User filters and sorts the results.
3. User opens a finding.
4. Frontend displays scanner evidence and AI analysis as separate sections.
5. User chooses whether to request a patch.

### Flow D — Review a patch
1. User requests a patch.
2. Frontend displays patch workflow status.
3. When available, frontend loads the patch diff and validation results.
4. User reviews the change and its evidence.
5. User may export the patch if the backend supports it.
6. No automatic merge or original-repository mutation occurs.

### Flow E — Read a report
1. User opens a completed scan report.
2. Frontend displays summary and detailed evidence.
3. User inspects individual findings and patch outcomes.
4. User exports the report if supported.

## 8. API integration expectations

Initial endpoint proposal (subject to backend contract finalization):

| Method | Endpoint | Frontend use |
|---|---|---|
| `POST` | `/api/v1/repositories/upload` | Upload ZIP |
| `POST` | `/api/v1/repositories/github` | Submit Git URL |
| `GET` | `/api/v1/repositories` | Repository list |
| `GET` | `/api/v1/repositories/{repository_id}` | Repository detail |
| `POST` | `/api/v1/scans` | Start scan |
| `GET` | `/api/v1/scans/{scan_id}` | Poll scan status |
| `GET` | `/api/v1/scans/{scan_id}/findings` | Findings list |
| `GET` | `/api/v1/findings/{finding_id}` | Finding detail |
| `POST` | `/api/v1/patches` | Request patch |
| `GET` | `/api/v1/patches/{patch_id}` | Patch detail/status |
| `POST` | `/api/v1/patches/{patch_id}/retry` | Retry repair |
| `GET` | `/api/v1/reports/{report_id}` | Report detail |

### API client rules
- Centralize base URL and request configuration.
- Keep endpoint functions typed.
- Do not call `fetch` directly throughout arbitrary UI components.
- Normalize API errors in one place.
- Handle expired/invalid sessions consistently once authentication is defined.
- Support pagination and filtering according to the backend contract.
- Never trust frontend-only authorization checks.

### Asynchronous operations
For v1, polling is sufficient:
- Poll only while a relevant screen is active.
- Use a reasonable interval and backoff strategy.
- Stop polling on terminal states.
- Handle network interruptions and stale data.
- Do not fabricate percentage progress if the backend only provides a coarse status.

A future WebSocket or Server-Sent Events channel requires a separately documented contract.

## 9. Frontend data and state conventions

Separate:
- **Server state:** repositories, scans, findings, patches, reports.
- **Local UI state:** open dialogs, selected tabs, temporary filters, expanded panels, unsaved form values.

Avoid copying server state into multiple unrelated global stores. Cache invalidation and refresh behavior should be defined per mutation.

Use stable backend IDs as entity keys. Do not derive security-critical status from display text.

## 10. Accessibility and responsive behavior

- Full keyboard navigation for interactive controls.
- Visible focus states.
- Semantic headings and landmarks.
- Accessible labels for inputs and icon-only buttons.
- Sufficient contrast in dark mode.
- Severity/status labels in text, not color alone.
- Diff viewer must remain readable at narrow widths.
- Tables should have a usable responsive strategy.
- Loading, empty, and error states must be distinguishable.

## 11. Testing expectations

The frontend test strategy should cover:
- Shared UI components.
- Form validation and repository submission.
- Scan status rendering and polling termination.
- Finding filters and details.
- Patch diff rendering and status labels.
- Report rendering.
- API error handling.
- Route access behavior.
- Critical end-to-end flows.

Exact test libraries are to be selected when the frontend foundation is implemented.

## 12. Non-functional requirements

- Keep feature modules cohesive and independently understandable.
- Avoid oversized components; split by responsibility.
- Use TypeScript strictness where practical.
- Keep API contracts synchronized with backend documentation.
- Do not place secrets in frontend environment variables; browser-exposed variables are public.
- Ensure frontend build configuration supports separate deployment from backend.
- Provide clear user feedback for long-running operations.

## 13. Out of scope for v1

Unless explicitly approved later:
- Automatic patch merge.
- Automatic deployment.
- IDE plugin.
- Real-time collaborative editing.
- Complex organization billing.
- Advanced role/permission administration UI.
- WebSocket progress streaming (polling first).
- Multi-language code editor experience beyond reviewing source context and diffs.

## 14. Implementation checklist

- [ ] Confirm routes and navigation.
- [ ] Confirm design tokens and component library approach.
- [ ] Confirm authentication/session contract.
- [ ] Confirm API request/response schemas with backend team.
- [ ] Implement application shell.
- [ ] Implement projects and repository intake.
- [ ] Implement scan progress and history.
- [ ] Implement findings list/detail.
- [ ] Implement patch review and validation display.
- [ ] Implement reports.
- [ ] Add accessibility and responsive checks.
- [ ] Add tests for critical flows.
