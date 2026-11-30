import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ApiClientError,
  buildQueryString,
  findingService,
  patchService,
  reportService,
  repositoryService,
  scanService,
} from '@/services';

describe('CodeGuard API Client & Services', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('builds clean query strings ignoring null, undefined, and empty strings', () => {
    expect(
      buildQueryString({
        scan_id: 'scan-1',
        severity: 'CRITICAL',
        status: '',
        offset: 0,
        ignored: undefined,
        empty: null,
      }),
    ).toBe('?scan_id=scan-1&severity=CRITICAL&offset=0');
  });

  it('normalizes structured backend APIErrorResponse envelopes into ApiClientError', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: {
            code: 'CONFLICT_ERROR',
            message: 'Patch has already been reviewed.',
            request_id: 'req-abc-123',
          },
        }),
        { status: 409, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    await expect(
      patchService.review('patch-1', {
        decision: 'approved',
        reviewed_by: 'security.lead@codeguard.local',
      }),
    ).rejects.toMatchObject({
      name: 'ApiClientError',
      status: 409,
      code: 'CONFLICT_ERROR',
      message: 'Patch has already been reviewed.',
      requestId: 'req-abc-123',
    });
  });

  it('sends multipart FormData without manual Content-Type on ZIP upload', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          id: 'repo-1',
          project_id: 'proj-1',
          name: 'demo-app',
          source_type: 'zip_upload',
          source_url: null,
          default_branch: null,
          primary_language: 'python',
          total_files: 5,
          has_tests: true,
          test_frameworks: ['pytest'],
          metadata_summary: {},
          created_at: '2026-11-29T10:00:00Z',
          updated_at: '2026-11-29T10:00:00Z',
        }),
        { status: 201, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    const file = new File(['zip-bytes'], 'demo-app.zip', { type: 'application/zip' });
    const result = await repositoryService.uploadZip({
      project_id: 'proj-1',
      name: 'demo-app',
      file,
    });

    expect(result.id).toBe('repo-1');
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/v1/repositories/upload');
    expect(init?.method).toBe('POST');
    expect(init?.body).toBeInstanceOf(FormData);
    expect((init?.headers as Headers).has('Content-Type')).toBe(false);
  });

  it('handles scan creation, finding filtering, and markdown report export', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ id: 'scan-1', status: 'pending' }), {
          status: 202,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ items: [], total: 0, limit: 20, offset: 0 }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response('# CodeGuard Report', {
          status: 200,
          headers: { 'Content-Type': 'text/markdown' },
        }),
      );

    const scan = await scanService.create({ repository_id: 'repo-1' });
    expect(scan.status).toBe('pending');

    const findings = await findingService.list({
      scan_id: 'scan-1',
      include_false_positives: false,
    });
    expect(findings.total).toBe(0);
    expect(fetchMock.mock.calls[1][0]).toBe(
      '/api/v1/findings?scan_id=scan-1&include_false_positives=false',
    );

    const markdown = await reportService.exportMarkdown('scan-1');
    expect(markdown).toContain('# CodeGuard Report');
  });

  it('wraps network failures in ApiClientError with NETWORK_ERROR code', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new TypeError('Failed to fetch'));

    await expect(scanService.getById('scan-99')).rejects.toBeInstanceOf(ApiClientError);
  });
});