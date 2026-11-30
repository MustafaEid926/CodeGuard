import type {
  TestExecutionStatus,
  TestSuiteKind,
  ValidationStatus,
} from './common';

export interface TestResultRecord {
  id: string;
  scan_id: string;
  patch_id: string | null;
  suite_kind: TestSuiteKind | string;
  runner: string;
  status: TestExecutionStatus | string;
  exit_code: number;
  timed_out: boolean;
  duration_seconds: number;
  passed_count: number;
  failed_count: number;
  error_count: number;
  skipped_count: number;
  failed_tests: string[];
  stdout_excerpt: string;
  stderr_excerpt: string;
  created_at: string;
}

export interface ReportSummary {
  id: string;
  scan_id: string;
  validation_status: ValidationStatus | string;
  human_review_required: boolean;
  original_repository_modified: boolean;
  retry_count: number;
  max_retries: number;
  attempts_made: number;
  created_at: string;
  updated_at: string;
}

export interface ReportDetail extends ReportSummary {
  repository_summary: Record<string, unknown>;
  findings_summary: Record<string, unknown>;
  selected_vulnerability_snapshot: Record<string, unknown>;
  proposed_patch_snapshot: Record<string, unknown>;
  retrieved_sources: Array<Record<string, unknown>>;
  test_evidence: Record<string, unknown>;
  execution_errors: Array<Record<string, unknown>>;
  remaining_risks: string[];
  verification_scope_note: string;
  test_results: TestResultRecord[];
}