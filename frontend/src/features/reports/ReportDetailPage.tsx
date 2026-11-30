import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  Download,
  Lock,
  ScanSearch,
  ShieldCheck,
} from 'lucide-react';
import { PageHeader } from '@/components/layout';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  ErrorAlert,
  LoadingState,
  SeverityBadge,
  ValidationStatusBadge,
} from '@/components/ui';
import { UnifiedDiffViewer } from '@/features/patches/UnifiedDiffViewer';
import { reportService } from '@/services';
import { formatDateTime, formatDuration, formatShortId } from '@/utils/formatters';

export function ReportDetailPage() {
  const { scanId = '' } = useParams<{ scanId: string }>();
  const [isExporting, setIsExporting] = useState(false);
  const [exportError, setExportError] = useState<unknown>(null);

  const reportQuery = useQuery({
    queryKey: ['reports', 'scan', scanId],
    queryFn: ({ signal }) => reportService.getByScanId(scanId, signal),
    enabled: Boolean(scanId),
  });

  const handleExportMarkdown = async () => {
    setExportError(null);
    setIsExporting(true);
    try {
      const markdown = await reportService.exportMarkdown(scanId);
      const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `codeguard-report-${scanId}.md`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setExportError(err);
    } finally {
      setIsExporting(false);
    }
  };

  if (reportQuery.isLoading) {
    return <LoadingState message="Loading final security report..." />;
  }

  if (reportQuery.isError || !reportQuery.data) {
    return (
      <ErrorAlert
        error={reportQuery.error}
        title="Report unavailable for this scan"
        onRetry={() => void reportQuery.refetch()}
      />
    );
  }

  const report = reportQuery.data;
  const selectedVuln = report.selected_vulnerability_snapshot ?? {};
  const proposedPatch = report.proposed_patch_snapshot ?? {};
  const unifiedDiff =
    typeof proposedPatch.unified_diff === 'string' ? proposedPatch.unified_diff : '';

  return (
    <section>
      <PageHeader
        title={`Security Report — Scan ${formatShortId(report.scan_id)}`}
        subtitle={`Generated ${formatDateTime(report.created_at)} • Complete evidence-based audit trail.`}
        breadcrumbs={[
          { label: 'Reports', to: '/reports' },
          { label: formatShortId(report.scan_id) },
        ]}
        actions={
          <>
            <Link to={`/scans/${report.scan_id}`}>
              <Button
                variant="secondary"
                leftIcon={<ScanSearch className="h-4 w-4" aria-hidden="true" />}
              >
                Scan Overview
              </Button>
            </Link>
            <Button
              isLoading={isExporting}
              leftIcon={<Download className="h-4 w-4" aria-hidden="true" />}
              onClick={() => void handleExportMarkdown()}
            >
              Export Markdown
            </Button>
          </>
        }
      />

      {exportError !== null && (
        <div className="mb-5">
          <ErrorAlert error={exportError} title="Markdown export failed" />
        </div>
      )}

      {/* Executive Safeguards Banner */}
      <div className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Validation Status</span>
            <div className="mt-2">
              <ValidationStatusBadge status={report.validation_status} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Governance Control</span>
            <div className="mt-2">
              <Badge tone={report.human_review_required ? 'medium' : 'neutral'}>
                <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                {report.human_review_required
                  ? 'Human Review Required'
                  : 'No Patch Pending'}
              </Badge>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Repository Integrity</span>
            <div className="mt-2">
              <Badge
                tone={report.original_repository_modified ? 'critical' : 'verified'}
              >
                <Lock className="h-3 w-3" aria-hidden="true" />
                {report.original_repository_modified
                  ? 'Modified'
                  : 'Original Repo Untouched'}
              </Badge>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Repair Iterations</span>
            <p className="mt-1.5 text-sm font-semibold text-text-primary">
              {report.attempts_made} attempts{' '}
              <span className="text-xs font-normal text-text-secondary">
                (retries: {report.retry_count}/{report.max_retries})
              </span>
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Selected Vulnerability Snapshot */}
      <Card className="mb-6">
        <CardHeader
          title="Targeted Vulnerability Snapshot"
          description="Highest-priority actionable finding selected for automated remediation."
          actions={
            <Link
              to={`/findings?scan_id=${report.scan_id}`}
              className="text-xs font-medium text-brand-primary hover:underline"
            >
              View all scan findings
            </Link>
          }
        />
        <CardContent className="text-xs">
          {Object.keys(selectedVuln).length === 0 ? (
            <p className="text-text-secondary">
              No actionable vulnerability was selected for automated patching in this scan.
            </p>
          ) : (
            <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              <div>
                <dt className="text-text-muted">Title</dt>
                <dd className="mt-1 font-semibold text-text-primary">
                  {String(selectedVuln.title ?? '—')}
                </dd>
              </div>
              <div>
                <dt className="text-text-muted">Rule ID / CWE</dt>
                <dd className="mt-1 font-mono text-text-primary break-all">
                  {String(selectedVuln.rule_id ?? '—')}
                  {selectedVuln.cwe_id ? ` (${String(selectedVuln.cwe_id)})` : ''}
                </dd>
              </div>
              <div>
                <dt className="text-text-muted">Location</dt>
                <dd className="mt-1 font-mono text-text-primary break-all">
                  {String(selectedVuln.file_path ?? '—')}:
                  {String(selectedVuln.start_line ?? '?')}
                </dd>
              </div>
              {typeof selectedVuln.scanner_severity === 'string' && (
                <div>
                  <dt className="text-text-muted">Scanner Severity</dt>
                  <dd className="mt-1">
                    <SeverityBadge severity={selectedVuln.scanner_severity} />
                  </dd>
                </div>
              )}
              {typeof selectedVuln.assessed_severity === 'string' && (
                <div>
                  <dt className="text-text-muted">AI Assessed Severity</dt>
                  <dd className="mt-1">
                    <SeverityBadge severity={selectedVuln.assessed_severity} />
                  </dd>
                </div>
              )}
            </dl>
          )}
        </CardContent>
      </Card>

      {/* Proposed Patch Snapshot */}
      {unifiedDiff && (
        <div className="mb-6">
          <div className="mb-2 flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-text-muted">
              Proposed Patch Snapshot
            </h2>
            <Link
              to={`/patches?scan_id=${report.scan_id}`}
              className="text-xs font-medium text-brand-primary hover:underline"
            >
              Open Patch Review Queue
            </Link>
          </div>
          <UnifiedDiffViewer
            diff={unifiedDiff}
            filePath={String(proposedPatch.file_path ?? 'patch.diff')}
          />
        </div>
      )}

      {/* Sandbox Test Execution Results */}
      <Card className="mb-6">
        <CardHeader
          title="Sandbox Verification Evidence"
          description="Exact baseline, regression, and security suites executed during validation."
        />
        <CardContent className="space-y-4">
          {report.test_results.length === 0 ? (
            <p className="text-xs text-text-secondary">
              No sandbox test suites were executed for this scan.
            </p>
          ) : (
            report.test_results.map((tr) => (
              <div
                key={tr.id}
                className="rounded-md border border-border-subtle bg-bg-elevated/40 p-4 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold uppercase text-text-primary">
                      {tr.suite_kind} Suite
                    </span>
                    <Badge tone="neutral">{tr.runner}</Badge>
                    <Badge
                      tone={
                        tr.status === 'passed'
                          ? 'verified'
                          : tr.status === 'skipped'
                            ? 'neutral'
                            : 'critical'
                      }
                    >
                      {tr.status}
                    </Badge>
                    {tr.timed_out && <Badge tone="critical">Timed Out</Badge>}
                  </div>
                  <span className="font-mono text-text-muted">
                    exit={tr.exit_code} • {formatDuration(tr.duration_seconds)}
                  </span>
                </div>

                <p className="mt-2 font-mono text-text-secondary">
                  Passed: {tr.passed_count} • Failed: {tr.failed_count} • Errors:{' '}
                  {tr.error_count} • Skipped: {tr.skipped_count}
                </p>

                {tr.failed_tests.length > 0 && (
                  <div className="mt-2 rounded border border-red-500/30 bg-red-500/10 p-2 font-mono text-red-200">
                    Failed tests: {tr.failed_tests.join(', ')}
                  </div>
                )}

                {(tr.stdout_excerpt || tr.stderr_excerpt) && (
                  <details className="mt-2">
                    <summary className="cursor-pointer text-brand-primary hover:underline">
                      Show container output excerpts
                    </summary>
                    {tr.stdout_excerpt && (
                      <pre className="mt-2 overflow-x-auto rounded bg-bg-canvas p-2.5 font-mono text-[11px] text-slate-300">
                        {tr.stdout_excerpt}
                      </pre>
                    )}
                    {tr.stderr_excerpt && (
                      <pre className="mt-2 overflow-x-auto rounded bg-bg-canvas p-2.5 font-mono text-[11px] text-red-200">
                        {tr.stderr_excerpt}
                      </pre>
                    )}
                  </details>
                )}
              </div>
            ))
          )}
        </CardContent>
      </Card>

      {/* Remaining Risks & Verification Scope Note */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader
            title="Remaining Risks & Caveats"
            description="Unresolved limitations or manual checks recommended after automated remediation."
          />
          <CardContent className="text-xs">
            {report.remaining_risks.length === 0 ? (
              <p className="text-text-secondary">
                No additional remaining risks were recorded by the workflow.
              </p>
            ) : (
              <ul className="space-y-2">
                {report.remaining_risks.map((risk, idx) => (
                  <li
                    key={idx}
                    className="flex items-start gap-2 rounded-md border border-yellow-500/25 bg-yellow-500/10 p-2.5 text-yellow-100"
                  >
                    <AlertTriangle
                      className="mt-0.5 h-3.5 w-3.5 shrink-0 text-yellow-300"
                      aria-hidden="true"
                    />
                    <span>{risk}</span>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader
            title="Verification Scope Note"
            description="Explicit boundary of what automated verification proves."
          />
          <CardContent className="space-y-3 text-xs">
            <p className="leading-relaxed text-text-secondary">
              {report.verification_scope_note}
            </p>
            {report.retrieved_sources.length > 0 && (
              <div className="border-t border-border-subtle pt-3">
                <p className="mb-1.5 font-semibold text-text-primary">
                  Knowledge Base Citations ({report.retrieved_sources.length})
                </p>
                <ul className="space-y-1 font-mono text-text-muted">
                  {report.retrieved_sources.map((src, idx) => (
                    <li key={idx} className="break-all">
                      • {String(src.title ?? src.document_id ?? JSON.stringify(src))}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </section>
  );
}