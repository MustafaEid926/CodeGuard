import type { RepositorySourceType } from './common';

export interface RepositoryGitImportRequest {
  project_id: string;
  name?: string | null;
  source_url: string;
  branch?: string | null;
}

export interface RepositoryZipUploadInput {
  project_id: string;
  name?: string;
  file: File;
}

export interface RepositorySummary {
  id: string;
  project_id: string;
  name: string;
  source_type: RepositorySourceType | string;
  source_url: string | null;
  default_branch: string | null;
  primary_language: string | null;
  total_files: number;
  has_tests: boolean;
  test_frameworks: string[];
  created_at: string;
  updated_at: string;
}

export interface RepositoryDetail extends RepositorySummary {
  metadata_summary: Record<string, unknown>;
}