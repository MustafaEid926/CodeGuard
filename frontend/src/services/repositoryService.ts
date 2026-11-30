import type {
  PaginatedResponse,
  PaginationParams,
  RepositoryDetail,
  RepositoryGitImportRequest,
  RepositorySummary,
  RepositoryZipUploadInput,
} from '@/types';
import { apiRequest } from './apiClient';

export interface ListRepositoriesParams extends PaginationParams {
  project_id?: string;
}

export const repositoryService = {
  list(
    params: ListRepositoriesParams = {},
    signal?: AbortSignal,
  ): Promise<PaginatedResponse<RepositorySummary>> {
    return apiRequest<PaginatedResponse<RepositorySummary>>('/repositories', {
      query: {
        project_id: params.project_id,
        limit: params.limit,
        offset: params.offset,
      },
      signal,
    });
  },

  getById(repositoryId: string, signal?: AbortSignal): Promise<RepositoryDetail> {
    return apiRequest<RepositoryDetail>(`/repositories/${repositoryId}`, { signal });
  },

  uploadZip(input: RepositoryZipUploadInput): Promise<RepositoryDetail> {
    const formData = new FormData();
    formData.append('project_id', input.project_id);
    if (input.name && input.name.trim()) {
      formData.append('name', input.name.trim());
    }
    formData.append('file', input.file);

    return apiRequest<RepositoryDetail>('/repositories/upload', {
      method: 'POST',
      body: formData,
    });
  },

  importGit(payload: RepositoryGitImportRequest): Promise<RepositoryDetail> {
    return apiRequest<RepositoryDetail>('/repositories/import-git', {
      method: 'POST',
      body: payload,
    });
  },

  delete(repositoryId: string): Promise<void> {
    return apiRequest<void>(`/repositories/${repositoryId}`, {
      method: 'DELETE',
      responseType: 'void',
    });
  },
};