import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { FindingDetailPage } from '@/features/findings/FindingDetailPage';
import { PatchDetailPage } from '@/features/patches/PatchDetailPage';
import { ReportDetailPage } from '@/features/reports/ReportDetailPage';

function renderRoute(ui: React.ReactElement, initialEntry: string) {
  const client = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });

  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[initialEntry]}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('Phase 4 Flows: Findings, Patch Review (HITL) & Reports', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('separates Verbatim Semgrep Evidence from AI Assessment and updates triage status', async () => {
    const user = userEvent.setup();
    let currentFinding = {
      id: 'finding-1',
      scan_id: 'scan-1',
      vulnerability_key: 'vuln-sqli-001',
      priority_rank: 1,
      analysis_source: 'llm',
      rule_id: 'python.security.formatted-sql',
      title: 'SQL Injection via f-string',
      cwe_id: 'CWE-89',
      owasp_categories: ['A03:2021 - Injection'],
      scanner_severity: 'HIGH',
      scanner_confidence: 'MEDIUM',
      file_path: 'app/db.py',
      start_line: 14,
      end_line: 16,
      code_snippet: 'cursor.execute(f"SELECT * FROM users WHERE id={uid}")',
      assessed_severity: 'CRITICAL',
      assessed_confidence: 'MEDIUM',
      is_likely_false_positive: false,
      false_positive_rationale: null,
      technical_explanation: 'Direct string interpolation into SQL query.',
      potential_impact: 'Arbitrary database compromise.',
      affected_code_paths: ['app/db.py:get_user'],
      recommended_remediation: 'Use parameterized query placeholders.',
      status: 'open',
      created_at: '2026-11-29T10:00:00Z',
      updated_at: '2026-11-29T10:00:00Z',
    };

    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/findings/finding-1/status') && init?.method === 'PATCH') {
        currentFinding = {
          ...currentFinding,
          status: 'false_positive',
          is_likely_false_positive: true,
        };
        return new Response(JSON.stringify(currentFinding), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/findings/finding-1')) {
        return new Response(JSON.stringify(currentFinding), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(
        JSON.stringify({ items: [], total: 0, limit: 10, offset: 0 }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    });

    renderRoute(
      <Routes>
        <Route path="/findings/:findingId" element={<FindingDetailPage />} />
      </Routes>,
      '/findings/finding-1',
    );

    expect(
      await screen.findByText('Verbatim Scanner Evidence (Semgrep)'),
    ).toBeInTheDocument();
    expect(screen.getByText('AI Contextual Assessment')).toBeInTheDocument();
    expect(screen.getByText('HIGH')).toBeInTheDocument();
    expect(screen.getByText('CRITICAL')).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText(/Update Triage/i), 'false_positive');

    expect(await screen.findByText('AI Flagged: Likely False Positive')).toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some(
        ([url, init]) =>
          String(url).endsWith('/findings/finding-1/status') && init?.method === 'PATCH',
      ),
    ).toBe(true);
  });

  it('renders unified diff separately from AI rationale and records Human-in-the-Loop approval without auto-merge', async () => {
    const user = userEvent.setup();
    let currentPatch = {
      id: 'patch-1',
      scan_id: 'scan-1',
      vulnerability_id: 'finding-1',
      file_path: 'app/db.py',
      unified_diff:
        '--- a/app/db.py\n+++ b/app/db.py\n@@ -14,1 +14,1 @@\n-cursor.execute(f"SELECT {uid}")\n+cursor.execute("SELECT %s", (uid,))\n',
      explanation: 'Replaced string interpolation with bind parameter.',
      expected_security_improvement: 'Blocks CWE-89 SQL injection.',
      attempt_number: 1,
      generation_status: 'applied',
      validation_status: 'Verified',
      review_status: 'pending_review',
      reviewed_by: null as string | null,
      review_notes: null as string | null,
      reviewed_at: null as string | null,
      hunks_applied: 1,
      lines_added: 1,
      lines_removed: 1,
      original_sha256: 'abc123',
      patched_sha256: 'def456',
      source_references: [{ document_id: 'owasp-sqli-py' }],
      error_message: null,
      created_at: '2026-11-29T10:01:00Z',
      updated_at: '2026-11-29T10:01:00Z',
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/patches/patch-1/review') && init?.method === 'POST') {
        currentPatch = {
          ...currentPatch,
          review_status: 'approved',
          reviewed_by: 'security.lead@codeguard.local',
          review_notes: 'Verified diff safely parameterizes query.',
          reviewed_at: '2026-11-29T10:05:00Z',
        };
        return new Response(JSON.stringify(currentPatch), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/patches/patch-1')) {
        return new Response(JSON.stringify(currentPatch), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(
        JSON.stringify({
          id: 'rep-1',
          scan_id: 'scan-1',
          validation_status: 'Verified',
          human_review_required: true,
          original_repository_modified: false,
          retry_count: 0,
          max_retries: 2,
          attempts_made: 1,
          repository_summary: {},
          findings_summary: {},
          selected_vulnerability_snapshot: {},
          proposed_patch_snapshot: {},
          retrieved_sources: [],
          test_evidence: {},
          execution_errors: [],
          remaining_risks: [],
          verification_scope_note: 'Scoped.',
          test_results: [
            {
              id: 'tr-1',
              scan_id: 'scan-1',
              patch_id: 'patch-1',
              suite_kind: 'security',
              runner: 'pytest',
              status: 'passed',
              exit_code: 0,
              timed_out: false,
              duration_seconds: 0.42,
              passed_count: 4,
              failed_count: 0,
              error_count: 0,
              skipped_count: 0,
              failed_tests: [],
              stdout_excerpt: '',
              stderr_excerpt: '',
              created_at: '2026-11-29T10:01:00Z',
            },
          ],
          created_at: '2026-11-29T10:01:00Z',
          updated_at: '2026-11-29T10:01:00Z',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    });

    renderRoute(
      <Routes>
        <Route path="/patches/:patchId" element={<PatchDetailPage />} />
      </Routes>,
      '/patches/patch-1',
    );

    expect(
      await screen.findByRole('region', { name: 'Unified diff for app/db.py' }),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /auto.?merge/i })).not.toBeInTheDocument();
    expect(
      screen.getByText('Replaced string interpolation with bind parameter.'),
    ).toBeInTheDocument();

    await user.type(
      screen.getByLabelText(/Reviewer Attribution/i),
      'security.lead@codeguard.local',
    );
    await user.type(
      screen.getByLabelText(/Review Notes/i),
      'Verified diff safely parameterizes query.',
    );
    await user.click(screen.getByRole('button', { name: 'Submit Approval Decision' }));

    expect(await screen.findByText('Patch Approved')).toBeInTheDocument();
    expect(screen.getByText('security.lead@codeguard.local')).toBeInTheDocument();
  });

  it('renders report sandbox test evidence and exports Markdown via API', async () => {
    const user = userEvent.setup();
    const createObjectUrlSpy = vi
      .spyOn(URL, 'createObjectURL')
      .mockReturnValue('blob:mock-report');
    const revokeObjectUrlSpy = vi
      .spyOn(URL, 'revokeObjectURL')
      .mockImplementation(() => {});
    const anchorClickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => {});

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/reports/scans/scan-1/export')) {
        return new Response('# CodeGuard Security Report', {
          status: 200,
          headers: { 'Content-Type': 'text/markdown' },
        });
      }
      return new Response(
        JSON.stringify({
          id: 'rep-1',
          scan_id: 'scan-1',
          validation_status: 'Verified',
          human_review_required: true,
          original_repository_modified: false,
          retry_count: 0,
          max_retries: 2,
          attempts_made: 1,
          repository_summary: {},
          findings_summary: { actionable_count: 1 },
          selected_vulnerability_snapshot: {
            title: 'SQL Injection via f-string',
            rule_id: 'python.security.formatted-sql',
            cwe_id: 'CWE-89',
            file_path: 'app/db.py',
            start_line: 14,
            scanner_severity: 'HIGH',
            assessed_severity: 'CRITICAL',
          },
          proposed_patch_snapshot: {},
          retrieved_sources: [{ document_id: 'owasp-sqli-py' }],
          test_evidence: {},
          execution_errors: [],
          remaining_risks: ['Audit legacy raw SQL helpers manually.'],
          verification_scope_note:
            'Verification is scoped strictly to executed Semgrep rules and sandboxed test suites.',
          test_results: [
            {
              id: 'tr-base',
              scan_id: 'scan-1',
              patch_id: null,
              suite_kind: 'baseline',
              runner: 'pytest',
              status: 'passed',
              exit_code: 0,
              timed_out: false,
              duration_seconds: 0.35,
              passed_count: 10,
              failed_count: 0,
              error_count: 0,
              skipped_count: 0,
              failed_tests: [],
              stdout_excerpt: '10 passed in 0.35s',
              stderr_excerpt: '',
              created_at: '2026-11-29T10:00:00Z',
            },
          ],
          created_at: '2026-11-29T10:01:00Z',
          updated_at: '2026-11-29T10:01:00Z',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    });

    renderRoute(
      <Routes>
        <Route path="/reports/:scanId" element={<ReportDetailPage />} />
      </Routes>,
      '/reports/scan-1',
    );

    expect(await screen.findByText('Original Repo Untouched')).toBeInTheDocument();
    expect(screen.getByText('baseline Suite')).toBeInTheDocument();
    expect(
      screen.getByText('Audit legacy raw SQL helpers manually.'),
    ).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Export Markdown' }));

    expect(createObjectUrlSpy).toHaveBeenCalledTimes(1);
    expect(anchorClickSpy).toHaveBeenCalledTimes(1);
    expect(revokeObjectUrlSpy).toHaveBeenCalledTimes(1);
  });
});