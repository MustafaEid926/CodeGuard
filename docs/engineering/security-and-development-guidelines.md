# CodeGuard — Security and Development Guidelines

## Security baseline

1. Treat uploaded repositories, archives, dependencies, and tests as untrusted.
2. Never run repository code directly on the application host.
3. Use disposable workspaces and constrained sandbox execution.
4. Disable sandbox network access by default.
5. Use non-root containers; never use privileged mode or mount the Docker socket.
6. Enforce CPU, memory, disk, process, and wall-clock limits.
7. Do not expose application secrets to sandbox jobs.
8. Validate ZIP paths and reject archive traversal.
9. Validate Git URLs and block localhost/private/link-local/metadata destinations.
10. Do not permit agents unrestricted shell access.
11. Validate model-generated patches and structured outputs.
12. Enforce authorization on every resource access.
13. Avoid logging source contents, credentials, or tokens.
14. Record security-sensitive actions and workflow outcomes.
15. Document residual risk; Docker is not a perfect security boundary.

## Engineering conventions

- Keep frontend and backend independent.
- Keep API contracts explicit and versioned.
- Keep controllers thin; put use cases in services.
- Keep deterministic tools separate from LLM reasoning.
- Use stable IDs and explicit lifecycle enums.
- Add tests with each feature.
- Prefer small, reviewable changes.
- Do not silently change architecture decisions.
- Update documentation when a contract or boundary changes.

## AI coding assistant workflow

Before implementing:
1. Read the root README.
2. Read the relevant architecture specification.
3. Identify the requested file/module and its dependencies.
4. Check whether any required decision is unresolved.

While implementing:
1. Change only the requested scope.
2. Follow existing boundaries.
3. Validate all external and model-generated inputs.
4. Add focused tests.

After implementing:
1. Run relevant tests.
2. Report exactly what changed and what was tested.
3. State any assumptions, limitations, or unverified behavior.
4. Update docs if architecture or API contracts changed.
