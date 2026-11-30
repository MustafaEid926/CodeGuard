import type {
  PatchGenerationStatus,
  PatchReviewDecision,
  PatchReviewStatus,
  ValidationStatus,
} from './common';

export interface PatchReviewRequest {
  decision: PatchReviewDecision;
  reviewed_by: string;
  review_notes?: string | null;
}

export interface PatchSummary {
  id: string;
  scan_id: string;
  vulnerability_id: string;
  file_path: string;
  attempt_number: number;
  generation_status: PatchGenerationStatus | string;
  validation_status: ValidationStatus | string;
  review_status: PatchReviewStatus | string;
  reviewed_by: string | null;
  reviewed_at: string | null;
  hunks_applied: number;
  lines_added: number;
  lines_removed: number;
  created_at: string;
  updated_at: string;
}

export interface PatchDetail extends PatchSummary {
  unified_diff: string;
  explanation: string;
  expected_security_improvement: string;
  review_notes: string | null;
  original_sha256: string | null;
  patched_sha256: string | null;
  source_references: Array<Record<string, unknown>>;
  error_message: string | null;
}