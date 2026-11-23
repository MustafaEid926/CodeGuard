# CodeGuard — Product Overview

## What is CodeGuard?

CodeGuard is an AI-assisted application-security platform that helps developers inspect repositories, understand security findings, explore trusted remediation guidance, generate candidate fixes, and validate those fixes in a constrained environment.

## Problem

Security findings can be difficult to interpret and remediate. Developers need more than a list of scanner alerts: they need code context, actionable explanations, remediation references, reviewable changes, and evidence that a proposed fix did not break existing behavior.

## Proposed solution

CodeGuard combines:
- Semgrep for deterministic static analysis.
- AI agents coordinated by LangGraph for analysis, research, repair, and testing workflow.
- Qdrant for retrieval over curated security knowledge.
- Docker for constrained test execution.
- PostgreSQL for operational records and workflow-related persistence.
- A React dashboard for repository management, findings, patch review, and reports.

## Main product modules

1. Projects and repositories.
2. Security scans.
3. Vulnerability findings.
4. Security knowledge and remediation research.
5. Patch generation and review.
6. Baseline and regression testing.
7. Reports and scan history.

## Product principles

- Human review remains central.
- Original repositories are not modified automatically.
- AI-generated changes are proposals, not trusted facts.
- Evidence and uncertainty must be visible.
- Untrusted code is isolated.
- Security outcomes are not overstated.
