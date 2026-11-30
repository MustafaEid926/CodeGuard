import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
  Modal,
  ReviewStatusBadge,
  ScanStatusBadge,
  SeverityBadge,
  ValidationStatusBadge,
} from '@/components/ui';
import { AppRoutes } from '@/app/routing/AppRouter';

describe('UI Primitives & AppShell Navigation', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders explicit accessible text labels on severity and status badges', () => {
    render(
      <div>
        <SeverityBadge severity="critical" />
        <ScanStatusBadge status="running" />
        <ValidationStatusBadge status="Verified" />
        <ReviewStatusBadge status="pending_review" />
      </div>,
    );

    expect(screen.getByText('CRITICAL')).toBeInTheDocument();
    expect(screen.getByText('Running')).toBeInTheDocument();
    expect(screen.getByText('Verified')).toBeInTheDocument();
    expect(screen.getByText('Pending Review')).toBeInTheDocument();
  });

  it('closes accessible dialog modal on Escape key and close button click', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();

    render(
      <Modal open title="Start Security Scan" onClose={onClose}>
        <p>Scan runs in an isolated sandbox.</p>
      </Modal>,
    );

    expect(screen.getByRole('dialog')).toBeInTheDocument();
    await user.keyboard('{Escape}');
    expect(onClose).toHaveBeenCalledTimes(1);

    await user.click(screen.getByLabelText('Close dialog'));
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it('renders AppShell landmarks, navigates between routes, and shows backend health', async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(
        JSON.stringify({
          status: 'ok',
          app_name: 'CodeGuard',
          environment: 'development',
          timestamp: '2026-11-29T10:00:00Z',
          dependencies: {},
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    const testClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={testClient}>
        <MemoryRouter initialEntries={['/']}>
          <AppRoutes />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(screen.getByRole('heading', { name: 'Security Dashboard' })).toBeInTheDocument();
    expect(await screen.findByText('Backend Healthy')).toBeInTheDocument();

    await user.click(screen.getByRole('link', { name: 'Repositories' }));
    expect(screen.getByRole('heading', { name: 'Repositories' })).toBeInTheDocument();

    await user.click(screen.getByRole('link', { name: 'Patch Review' }));
    expect(screen.getByRole('heading', { name: 'Patch Review' })).toBeInTheDocument();
  });
});
