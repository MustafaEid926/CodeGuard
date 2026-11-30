import type {
  ConfidenceLevel,
  SeverityLevel,
  VulnerabilityStatus,
} from './common';

export interface VulnerabilityStatusUpdateRequest {
  status: VulnerabilityStatus;
}

export interface VulnerabilitySummary {
  id: string;
  scan_id: string;
  vulnerability_key: string;
  priority_rank: number;
  analysis_source: string;

  // Verbatim Semgrep scanner evidence
  rule_id: string;
  title: string;
  cwe_id: string | null;
  owasp_categories: string[];
  scanner_severity: SeverityLevel | string;
  scanner_confidence: ConfidenceLevel | string;
  file_path: string;
  start_line: number;
  end_line: number;

  // AI contextual assessment
  assessed_severity: SeverityLevel | string;
  assessed_confidence: ConfidenceLevel | string;
  is_likely_false_positive: boolean;

  status: VulnerabilityStatus | string;
  created_at: string;
  updated_at: string;
}

export interface VulnerabilityDetail extends VulnerabilitySummary {
  code_snippet: string;
  false_positive_rationale: string | null;
  technical_explanation: string;
  potential_impact: string;
  affected_code_paths: string[];
  recommended_remediation: string;
}

export interface ScanFindingsSummary {
  scan_id: string;
  total_findings: number;
  actionable_count: number;
  false_positive_count: number;
  by_severity: Record<SeverityLevel, number>;
}