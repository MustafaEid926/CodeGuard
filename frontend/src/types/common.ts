export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type ConfidenceLevel = 'HIGH' | 'MEDIUM' | 'LOW';

export type RepositorySourceType = 'zip_upload' | 'git_url';

export type ScanStatus = 'pending' | 'running' | 'completed' | 'failed' | 'cancelled';
export type ValidationStatus =
  | 'Verified'
  | 'Failed'
  | 'Unverified'
  | 'NoActionableFindings';

export type VulnerabilityStatus =
  | 'open'
  | 'verified'
  | 'false_positive'
  | 'ignored'
  | 'resolved';

export type PatchGenerationStatus = 'applied' | 'failed' | 'skipped';
export type PatchReviewStatus = 'pending_review' | 'approved' | 'rejected';
export type PatchReviewDecision = 'approved' | 'rejected';

export type TestSuiteKind = 'baseline' | 'regression' | 'security';
export type TestExecutionStatus =
  | 'passed'
  | 'failed'
  | 'timed_out'
  | 'error'
  | 'skipped';

export interface PaginationParams {
  limit?: number;
  offset?: number;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface APIErrorDetail {
  code: string;
  message: string;
  details?: Record<string, unknown> | Array<Record<string, unknown>> | null;
  request_id?: string | null;
}

export interface APIErrorResponse {
  error: APIErrorDetail;
}

export interface ServiceHealthStatus {
  status: 'healthy' | 'degraded' | 'unavailable';
  detail?: string | null;
}

export interface HealthCheckResponse {
  status: 'ok' | 'degraded';
  app_name: string;
  environment: string;
  timestamp: string;
  dependencies: Record<string, ServiceHealthStatus>;
}