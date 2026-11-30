import { ENV } from '@/app/config/env';
import type { APIErrorResponse } from '@/types';

export class ApiClientError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly details?: Record<string, unknown> | Array<Record<string, unknown>> | null;
  public readonly requestId?: string | null;

  constructor(params: {
    status: number;
    code: string;
    message: string;
    details?: Record<string, unknown> | Array<Record<string, unknown>> | null;
    requestId?: string | null;
  }) {
    super(params.message);
    this.name = 'ApiClientError';
    this.status = params.status;
    this.code = params.code;
    this.details = params.details;
    this.requestId = params.requestId;
  }
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
  query?: Record<string, string | number | boolean | null | undefined>;
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  responseType?: 'json' | 'text' | 'void';
  /** Use absolute or root-relative URL (e.g. '/health') instead of API_BASE_URL. */
  rawUrl?: string;
}

export function buildQueryString(
  params?: Record<string, string | number | boolean | null | undefined>,
): string {
  if (!params) return '';
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') {
      search.set(key, String(value));
    }
  }
  const serialized = search.toString();
  return serialized ? `?${serialized}` : '';
}

async function parseErrorResponse(response: Response): Promise<ApiClientError> {
  const headerRequestId = response.headers.get('X-Request-ID');

  try {
    const data = (await response.json()) as Partial<APIErrorResponse>;
    if (data?.error && typeof data.error.message === 'string') {
      return new ApiClientError({
        status: response.status,
        code: data.error.code || 'API_ERROR',
        message: data.error.message,
        details: data.error.details ?? null,
        requestId: data.error.request_id ?? headerRequestId,
      });
    }
  } catch {
    // Response body is not valid JSON; fall through to generic error.
  }

  return new ApiClientError({
    status: response.status,
    code: response.status >= 500 ? 'INTERNAL_SERVER_ERROR' : 'HTTP_ERROR',
    message: response.statusText || `Request failed with status ${response.status}`,
    requestId: headerRequestId,
  });
}

export async function apiRequest<T>(
  path: string,
  options: RequestOptions = {},
): Promise<T> {
  const {
    method = 'GET',
    query,
    body,
    headers = {},
    signal,
    responseType = 'json',
    rawUrl,
  } = options;

  const base = rawUrl ?? `${ENV.API_BASE_URL}${path.startsWith('/') ? path : `/${path}`}`;
  const url = `${base}${buildQueryString(query)}`;

  const requestHeaders = new Headers(headers);
  let requestBody: BodyInit | undefined;

  if (body instanceof FormData) {
    // Let the browser set multipart/form-data boundary automatically.
    requestBody = body;
  } else if (body !== undefined) {
    requestHeaders.set('Content-Type', 'application/json');
    requestBody = JSON.stringify(body);
  }

  let response: Response;
  try {
    response = await fetch(url, {
      method,
      headers: requestHeaders,
      body: requestBody,
      signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err;
    }
    throw new ApiClientError({
      status: 0,
      code: 'NETWORK_ERROR',
      message: 'Unable to reach CodeGuard backend. Check that the API server is running.',
    });
  }

  if (!response.ok) {
    throw await parseErrorResponse(response);
  }

  if (responseType === 'void' || response.status === 204) {
    return undefined as T;
  }

  if (responseType === 'text') {
    return (await response.text()) as T;
  }

  return (await response.json()) as T;
}