import type {
  PaginatedResponse,
  PaginationParams,
  ScanCreateRequest,
  ScanDetail,
  ScanSummary,
} from '@/types';
import { apiRequest } from './apiClient';

export interface ListScansParams extends PaginationParams {
  repository_id?: string;
  status?: string;
}

export const scanService = {
  list(
    params: ListScansParams = {},
    signal?: AbortSignal,
  ): Promise<PaginatedResponse<ScanSummary>> {
    return apiRequest<PaginatedResponse<ScanSummary>>('/scans', {
      query: {
        repository_id: params.repository_id,
        status: params.status,
        limit: params.limit,
        offset: params.offset,
      },
      signal,
    });
  },

  getById(scanId: string, signal?: AbortSignal): Promise<ScanDetail> {
    return apiRequest<ScanDetail>(`/scans/${scanId}`, { signal });
  },

  create(payload: ScanCreateRequest): Promise<ScanDetail> {
    return apiRequest<ScanDetail>('/scans', {
      method: 'POST',
      body: payload,
    });
  },

  cancel(scanId: string): Promise<ScanDetail> {
    return apiRequest<ScanDetail>(`/scans/${scanId}/cancel`, {
      method: 'POST',
    });
  },
};