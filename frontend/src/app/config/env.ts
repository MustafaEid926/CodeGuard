const rawApiBase = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.trim();
const rawDefaultProjectId = (
  import.meta.env.VITE_DEFAULT_PROJECT_ID as string | undefined
)?.trim();

export const ENV = {
  /** Base path for CodeGuard API v1 (uses Vite proxy '/api/v1' in local dev). */
  API_BASE_URL: (rawApiBase || '/api/v1').replace(/\/+$/, ''),
  /** Root backend URL for system endpoints like /health. */
  HEALTH_URL: rawApiBase
    ? `${rawApiBase.replace(/\/api\/v1\/?$/, '').replace(/\/+$/, '')}/health`
    : '/health',
  /** Optional default project UUID for rapid local testing before Auth/Projects API. */
  DEFAULT_PROJECT_ID: rawDefaultProjectId || '',
  /** Polling interval for active scans (ms). */
  SCAN_POLL_INTERVAL_MS: 3_000,
} as const;

