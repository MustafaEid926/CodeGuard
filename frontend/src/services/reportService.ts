import type {
  PaginatedResponse,
  PaginationParams,
  ReportDetail,
  ReportSummary,
} from '@/types';
import { apiRequest } from './apiClient';

export interface ListReportsParams extends PaginationParams {
  validation_status?: string;
}

export const reportService = {
  list(
    params: ListReportsParams = {},
    signal?: AbortSignal,
  ): Promise<PaginatedResponse<ReportSummary>> {
    return apiRequest<PaginatedResponse<ReportSummary>>('/reports', {
      query: {
        validation_status: params.validation_status,
        limit: params.limit,
        offset: params.offset,
      },
      signal,
    });
  },

  getByScanId(scanId: string, signal?: AbortSignal): Promise<ReportDetail> {
    return apiRequest<ReportDetail>(`/reports/scans/${scanId}`, { signal });
  },

  getById(reportId: string, signal?: AbortSignal): Promise<ReportSummary> {
    return apiRequest<ReportSummary>(`/reports/${reportId}`, { signal });
  },

  exportMarkdown(scanId: string, signal?: AbortSignal): Promise<string> {
    return apiRequest<string>(`/reports/scans/${scanId}/export`, {
      responseType: 'text',
      signal,
    });
  },
};