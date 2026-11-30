import type {
  PaginatedResponse,
  PaginationParams,
  PatchDetail,
  PatchReviewRequest,
  PatchSummary,
} from '@/types';
import { apiRequest } from './apiClient';

export interface ListPatchesParams extends PaginationParams {
  scan_id?: string;
  vulnerability_id?: string;
  review_status?: string;
}

export const patchService = {
  list(
    params: ListPatchesParams = {},
    signal?: AbortSignal,
  ): Promise<PaginatedResponse<PatchSummary>> {
    return apiRequest<PaginatedResponse<PatchSummary>>('/patches', {
      query: {
        scan_id: params.scan_id,
        vulnerability_id: params.vulnerability_id,
        review_status: params.review_status,
        limit: params.limit,
        offset: params.offset,
      },
      signal,
    });
  },

  getById(patchId: string, signal?: AbortSignal): Promise<PatchDetail> {
    return apiRequest<PatchDetail>(`/patches/${patchId}`, { signal });
  },

  review(patchId: string, payload: PatchReviewRequest): Promise<PatchDetail> {
    return apiRequest<PatchDetail>(`/patches/${patchId}/review`, {
      method: 'POST',
      body: payload,
    });
  },
};
