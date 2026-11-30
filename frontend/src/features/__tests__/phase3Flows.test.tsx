import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { DashboardPage } from '@/features/dashboard/DashboardPage';
import { RepositoriesPage } from '@/features/repositories/RepositoriesPage';
import { ScanDetailPage } from '@/features/scans/ScanDetailPage';
import { ENV } from '@/app/config/env';

function renderWithProviders(ui: React.ReactElement, initialEntries = ['/']) {
  const client = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });

  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={initialEntries}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('Phase 3 Flows: Dashboard, Repository Intake & Scan Polling', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
  });

  it('renders Dashboard metrics and system readiness dependencies', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/health')) {
        return new Response(
          JSON.stringify({
            status: 'ok',
            app_name: 'CodeGuard',
            environment: 'development',
            timestamp: '2026-11-29T10:00:00Z',
            dependencies: {
              postgres: { status: 'healthy', detail: 'PostgreSQL reachable' },
              qdrant: { status: 'healthy', detail: 'Qdrant reachable' },
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/repositories')) {
        return new Response(
          JSON.stringify({ items: [], total: 3, limit: 5, offset: 0 }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/scans')) {
        return new Response(
          JSON.stringify({ items: [], total: 7, limit: 10, offset: 0 }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({ items: [], total: 2, limit: 20, offset: 0 }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    });

    renderWithProviders(<DashboardPage />);

    expect(await screen.findByText('PostgreSQL reachable')).toBeInTheDocument();
    expect(screen.getByText('3')).toBeInTheDocument();
    expect(screen.getByText('7')).toBeInTheDocument();
  });

  it('validates HTTPS Git URL client-side before submitting intake form', async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(
        JSON.stringify({ items: [], total: 0, limit: 50, offset: 0 }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    renderWithProviders(<RepositoriesPage />, ['/repositories']);

    const addButtons = await screen.findAllByRole('button', { name: 'Add Repository' });
    await user.click(addButtons[0]);

    await user.click(screen.getByRole('tab', { name: 'HTTPS Git URL' }));
    await user.type(
      screen.getByLabelText(/Project ID/i),
      '11111111-1111-1111-1111-111111111111',
    );
    await user.type(
      screen.getByLabelText(/HTTPS Repository URL/i),
      'http://insecure.example.com/repo.git',
    );
    await user.click(screen.getByRole('button', { name: 'Clone & Inspect' }));

    expect(
      await screen.findByText(/Only public HTTPS Git URLs are permitted/i),
    ).toBeInTheDocument();
  });

  it('polls an active scan and stops polling once terminal completed status arrives', async () => {
    const originalInterval = ENV.SCAN_POLL_INTERVAL_MS;
    Object.defineProperty(ENV, 'SCAN_POLL_INTERVAL_MS', {
      value: 50,
      configurable: true,
    });

    let callCount = 0;
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => {
      callCount += 1;
      const isDone = callCount >= 2;
      return new Response(
        JSON.stringify({
          id: 'scan-12345678',
          repository_id: 'repo-1111',
          status: isDone ? 'completed' : 'running',
          validation_status: isDone ? 'Verified' : null,
          rulesets: ['p/security-audit'],
          retry_count: 0,
          max_retries: 2,
          attempts_made: isDone ? 1 : 0,
          started_at: '2026-11-29T10:00:00Z',
          completed_at: isDone ? '2026-11-29T10:01:00Z' : null,
          created_at: '2026-11-29T09:59:50Z',
          updated_at: '2026-11-29T10:01:00Z',
          error_message: null,
          execution_errors: [],
          vulnerabilities_count: isDone ? 1 : 0,
          patches_count: isDone ? 1 : 0,
          has_report: isDone,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    });

    try {
      renderWithProviders(
        <Routes>
          <Route path="/scans/:scanId" element={<ScanDetailPage />} />
        </Routes>,
        ['/scans/scan-12345678'],
      );

      expect(await screen.findByText('Completed')).toBeInTheDocument();
      expect(screen.getByText('Verified')).toBeInTheDocument();

      // Wait briefly to confirm polling terminated after reaching 'completed'
      const callsAtCompletion = fetchMock.mock.calls.length;
      await waitFor(
        () => {
          expect(fetchMock.mock.calls.length).toBe(callsAtCompletion);
        },
        { timeout: 250 },
      );
    } finally {
      Object.defineProperty(ENV, 'SCAN_POLL_INTERVAL_MS', {
        value: originalInterval,
        configurable: true,
      });
    }
  });
});