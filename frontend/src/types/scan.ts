import type { ScanStatus, ValidationStatus } from './common';

export interface ScanCreateRequest {
  repository_id: string;
  rulesets?: string[];
  max_retries?: number;
}

export interface ScanSummary {
  id: string;
  repository_id: string;
  status: ScanStatus | string;
  validation_status: ValidationStatus | string | null;
  rulesets: string[];
  retry_count: number;
  max_retries: number;
  attempts_made: number;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScanDetail extends ScanSummary {
  error_message: string | null;
  execution_errors: Array<Record<string, unknown>>;
  vulnerabilities_count: number;
  patches_count: number;
  has_report: boolean;
}

export const TERMINAL_SCAN_STATUSES: ReadonlySet<string> = new Set([
  'completed',
  'failed',
  'cancelled',
]);