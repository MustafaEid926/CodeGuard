import type {
  PaginatedResponse,
  PaginationParams,
  ScanFindingsSummary,
  VulnerabilityDetail,
  VulnerabilityStatusUpdateRequest,
  VulnerabilitySummary,
} from '@/types';
import { apiRequest } from './apiClient';

export interface ListFindingsParams extends PaginationParams {
  scan_id?: string;
  severity?: string;
  status?: string;
  include_false_positives?: boolean;
}

export const findingService = {
  list(
    params: ListFindingsParams = {},
    signal?: AbortSignal,
  ): Promise<PaginatedResponse<VulnerabilitySummary>> {
    return apiRequest<PaginatedResponse<VulnerabilitySummary>>('/findings', {
      query: {
        scan_id: params.scan_id,
        severity: params.severity,
        status: params.status,
        include_false_positives: params.include_false_positives,
        limit: params.limit,
        offset: params.offset,
      },
      signal,
    });
  },

  getById(findingId: string, signal?: AbortSignal): Promise<VulnerabilityDetail> {
    return apiRequest<VulnerabilityDetail>(`/findings/${findingId}`, { signal });
  },

  getScanSummary(scanId: string, signal?: AbortSignal): Promise<ScanFindingsSummary> {
    return apiRequest<ScanFindingsSummary>(`/findings/scans/${scanId}/summary`, {
      signal,
    });
  },

  updateStatus(
    findingId: string,
    payload: VulnerabilityStatusUpdateRequest,
  ): Promise<VulnerabilityDetail> {
    return apiRequest<VulnerabilityDetail>(`/findings/${findingId}/status`, {
      method: 'PATCH',
      body: payload,
    });
  },
};