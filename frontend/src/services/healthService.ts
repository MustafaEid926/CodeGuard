import { ENV } from '@/app/config/env';
import type { HealthCheckResponse } from '@/types';
import { apiRequest } from './apiClient';

export const healthService = {
  async getHealth(signal?: AbortSignal): Promise<HealthCheckResponse> {
    // /health may return 503 with a valid HealthCheckResponse JSON when a dependency is degraded.
    const response = await fetch(ENV.HEALTH_URL, { signal });
    const data = (await response.json()) as HealthCheckResponse;
    return data;
  },

  getRootMetadata(signal?: AbortSignal): Promise<Record<string, string>> {
    return apiRequest<Record<string, string>>('', {
      rawUrl: ENV.HEALTH_URL.replace(/\/health$/, '/'),
      signal,
    });
  },
};