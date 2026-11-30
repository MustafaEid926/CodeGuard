import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Filter, RefreshCw, ShieldAlert, X } from 'lucide-react';
import { PageHeader } from '@/components/layout';
import {
  Badge,
  Button,
  Card,
  CardContent,
  EmptyState,
  ErrorAlert,
  LoadingState,
  SeverityBadge,
} from '@/components/ui';
import { findingService } from '@/services';
import { formatShortId } from '@/utils/formatters';

const SEVERITY_OPTIONS = ['', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const;
const STATUS_OPTIONS = ['', 'open', 'verified', 'false_positive', 'ignored', 'resolved'] as const;

export function FindingsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const scanIdParam = searchParams.get('scan_id')?.trim() || '';

  const [severity, setSeverity] = useState<string>('');
  const [status, setStatus] = useState<string>('');
  const [includeFalsePositives, setIncludeFalsePositives] = useState<boolean>(true);

  const findingsQuery = useQuery({
    queryKey: [
      'findings',
      {
        scan_id: scanIdParam || undefined,
        severity: severity || undefined,
        status: status || undefined,
        include_false_positives: includeFalsePositives,
        limit: 50,
        offset: 0,
      },
    ],
    queryFn: ({ signal }) =>
      findingService.list(
        {
          scan_id: scanIdParam || undefined,
          severity: severity || undefined,
          status: status || undefined,
          include_false_positives: includeFalsePositives,
          limit: 50,
          offset: 0,
        },
        signal,
      ),
  });

  const summaryQuery = useQuery({
    queryKey: ['findings', 'summary', scanIdParam],
    queryFn: ({ signal }) => findingService.getScanSummary(scanIdParam, signal),
    enabled: Boolean(scanIdParam),
    retry: false,
  });

  const items = findingsQuery.data?.items ?? [];

  const clearScanFilter = () => {
    const next = new URLSearchParams(searchParams);
    next.delete('scan_id');
    setSearchParams(next);
  };

  return (
    <section>
      <PageHeader
        title="Security Findings"
        subtitle="Inspect prioritized vulnerabilities with explicit separation between Semgrep evidence and AI assessment."
        actions={
          <Button
            variant="secondary"
            leftIcon={<RefreshCw className="h-4 w-4" aria-hidden="true" />}
            onClick={() => void findingsQuery.refetch()}
          >
            Refresh
          </Button>
        }
      />

      {scanIdParam && (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-blue-500/30 bg-blue-500/10 px-4 py-2.5 text-xs text-blue-200">
          <div className="flex flex-wrap items-center gap-2">
            <Filter className="h-3.5 w-3.5" aria-hidden="true" />
            <span>
              Scoped to Scan{' '}
              <Link
                to={`/scans/${scanIdParam}`}
                className="font-mono font-semibold underline hover:text-white"
              >
                {formatShortId(scanIdParam)}
              </Link>
            </span>
            {summaryQuery.data && (
              <span className="text-blue-200/80">
                • {summaryQuery.data.actionable_count} actionable,{' '}
                {summaryQuery.data.false_positive_count} likely false positives
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={clearScanFilter}
            className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs hover:bg-blue-500/20 cursor-pointer"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
            Show All Scans
          </button>
        </div>
      )}

      {/* Filter Bar */}
      <Card className="mb-5">
        <CardContent className="flex flex-wrap items-end gap-4 p-4">
          <div>
            <label
              htmlFor="findings-severity-filter"
              className="block text-xs font-medium text-text-muted"
            >
              AI Assessed Severity
            </label>
            <select
              id="findings-severity-filter"
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              className="mt-1 rounded-md border border-border-strong bg-bg-canvas px-3 py-1.5 text-xs text-text-primary"
            >
              {SEVERITY_OPTIONS.map((opt) => (
                <option key={opt || 'all'} value={opt}>
                  {opt || 'All Severities'}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="findings-status-filter"
              className="block text-xs font-medium text-text-muted"
            >
              Triage Status
            </label>
            <select
              id="findings-status-filter"
              value={status}
              onChange={(e) => setStatus(e.target.value)}
              className="mt-1 rounded-md border border-border-strong bg-bg-canvas px-3 py-1.5 text-xs text-text-primary"
            >
              {STATUS_OPTIONS.map((opt) => (
                <option key={opt || 'all'} value={opt}>
                  {opt ? opt.replace('_', ' ') : 'All Statuses'}
                </option>
              ))}
            </select>
          </div>

          <label className="inline-flex items-center gap-2 pb-1.5 text-xs text-text-secondary cursor-pointer select-none">
            <input
              type="checkbox"
              checked={includeFalsePositives}
              onChange={(e) => setIncludeFalsePositives(e.target.checked)}
              className="h-4 w-4 rounded border-border-strong bg-bg-canvas accent-brand-primary"
            />
            Include likely false positives
          </label>
        </CardContent>
      </Card>

      {findingsQuery.isError && (
        <div className="mb-4">
          <ErrorAlert
            error={findingsQuery.error}
            title="Failed to load findings"
            onRetry={() => void findingsQuery.refetch()}
          />
        </div>
      )}

      {findingsQuery.isLoading ? (
        <LoadingState message="Loading security findings..." />
      ) : items.length === 0 ? (
        <EmptyState
          icon={<ShieldAlert className="h-5 w-5" aria-hidden="true" />}
          title="No findings match the current filters"
          description="Try widening your severity or status filters, or run a scan on an ingested repository."
        />
      ) : (
        <Card>
          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border-subtle bg-bg-elevated/50 text-xs uppercase tracking-wider text-text-muted">
                  <tr>
                    <th className="px-4 py-3 font-medium">Rank</th>
                    <th className="px-4 py-3 font-medium">Finding & Location</th>
                    <th className="px-4 py-3 font-medium">Scanner</th>
                    <th className="px-4 py-3 font-medium">AI Assessed</th>
                    <th className="px-4 py-3 font-medium">Status</th>
                    <th className="px-4 py-3 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle">
                  {items.map((finding) => (
                    <tr
                      key={finding.id}
                      className="hover:bg-bg-elevated/40 transition-colors"
                    >
                      <td className="px-4 py-3 font-mono text-xs text-text-muted">
                        #{finding.priority_rank}
                      </td>
                      <td className="px-4 py-3">
                        <Link
                          to={`/findings/${finding.id}`}
                          className="font-medium text-text-primary hover:text-brand-primary transition-colors"
                        >
                          {finding.title}
                        </Link>
                        <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-xs text-text-muted">
                          <span>
                            {finding.file_path}:{finding.start_line}
                          </span>
                          {finding.cwe_id && (
                            <Badge tone="neutral">{finding.cwe_id}</Badge>
                          )}
                          {finding.is_likely_false_positive && (
                            <Badge tone="info">Likely False Positive</Badge>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <SeverityBadge severity={finding.scanner_severity} />
                      </td>
                      <td className="px-4 py-3">
                        <SeverityBadge severity={finding.assessed_severity} />
                      </td>
                      <td className="px-4 py-3">
                        <Badge
                          tone={
                            finding.status === 'verified' || finding.status === 'resolved'
                              ? 'verified'
                              : finding.status === 'false_positive' || finding.status === 'ignored'
                                ? 'neutral'
                                : 'medium'
                          }
                        >
                          {finding.status.replace('_', ' ')}
                        </Badge>
                      </td>
                      <td className="px-4 py-3 text-right">
                        <Link
                          to={`/findings/${finding.id}`}
                          className="text-xs font-medium text-brand-primary hover:underline"
                        >
                          Investigate
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      )}
    </section>
  );
}