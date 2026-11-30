import { Link, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  FileText,
  GitPullRequestDraft,
  RefreshCw,
  ShieldAlert,
  StopCircle,
} from 'lucide-react';
import { ENV } from '@/app/config/env';
import { PageHeader } from '@/components/layout';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  ErrorAlert,
  LoadingState,
  ScanStatusBadge,
  ValidationStatusBadge,
} from '@/components/ui';
import { scanService } from '@/services';
import { TERMINAL_SCAN_STATUSES } from '@/types';
import { formatDateTime, formatShortId } from '@/utils/formatters';

export function ScanDetailPage() {
  const { scanId = '' } = useParams<{ scanId: string }>();
  const queryClient = useQueryClient();

  const scanQuery = useQuery({
    queryKey: ['scans', scanId],
    queryFn: ({ signal }) => scanService.getById(scanId, signal),
    enabled: Boolean(scanId),
    refetchInterval: (query) => {
      const currentStatus = query.state.data?.status;
      if (!currentStatus || TERMINAL_SCAN_STATUSES.has(currentStatus)) {
        return false;
      }
      return ENV.SCAN_POLL_INTERVAL_MS;
    },
  });

  const cancelMutation = useMutation({
    mutationFn: () => scanService.cancel(scanId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['scans', scanId] });
      void queryClient.invalidateQueries({ queryKey: ['scans'] });
    },
  });

  if (scanQuery.isLoading) {
    return <LoadingState message="Loading scan telemetry..." />;
  }

  if (scanQuery.isError || !scanQuery.data) {
    return (
      <ErrorAlert
        error={scanQuery.error}
        title="Unable to load scan details"
        onRetry={() => void scanQuery.refetch()}
      />
    );
  }

  const scan = scanQuery.data;
  const isActive = !TERMINAL_SCAN_STATUSES.has(scan.status);

  return (
    <section>
      <PageHeader
        title={`Scan ${formatShortId(scan.id)}`}
        subtitle="Real-time status polling stops automatically once the workflow reaches a terminal state."
        breadcrumbs={[
          { label: 'Scans', to: '/scans' },
          { label: formatShortId(scan.id) },
        ]}
        actions={
          <>
            <Button
              variant="secondary"
              leftIcon={<RefreshCw className="h-4 w-4" aria-hidden="true" />}
              onClick={() => void scanQuery.refetch()}
            >
              Refresh
            </Button>
            {isActive && (
              <Button
                variant="danger"
                isLoading={cancelMutation.isPending}
                leftIcon={<StopCircle className="h-4 w-4" aria-hidden="true" />}
                onClick={() => cancelMutation.mutate()}
              >
                Cancel Scan
              </Button>
            )}
          </>
        }
      />

      {isActive && (
        <div
          role="status"
          aria-live="polite"
          className="mb-6 flex items-center justify-between rounded-lg border border-blue-500/35 bg-blue-500/10 px-4 py-3 text-xs text-blue-200"
        >
          <span>
            Workflow is currently <strong>{scan.status}</strong>. Automatically polling
            every {Math.round(ENV.SCAN_POLL_INTERVAL_MS / 1000)}s until completion.
          </span>
          <ScanStatusBadge status={scan.status} />
        </div>
      )}

      {scan.error_message && (
        <div className="mb-6">
          <ErrorAlert
            error={new Error(scan.error_message)}
            title="Scan execution failed"
          />
        </div>
      )}

      {cancelMutation.error && (
        <div className="mb-6">
          <ErrorAlert error={cancelMutation.error} title="Failed to cancel scan" />
        </div>
      )}

      {/* Telemetry Grid */}
      <div className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Workflow Status</span>
            <div className="mt-2">
              <ScanStatusBadge status={scan.status} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Validation Outcome</span>
            <div className="mt-2">
              <ValidationStatusBadge status={scan.validation_status} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Findings & Patches</span>
            <p className="mt-1.5 text-sm font-semibold text-text-primary">
              {scan.vulnerabilities_count} findings • {scan.patches_count} patches
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Repair Attempts</span>
            <p className="mt-1.5 text-sm font-semibold text-text-primary">
              {scan.attempts_made} (retries: {scan.retry_count}/{scan.max_retries})
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Navigation to Artifacts */}
      <div className="mb-6 grid gap-4 md:grid-cols-3">
        <Link to={`/findings?scan_id=${scan.id}`} className="block group">
          <Card className="h-full transition-colors group-hover:border-border-strong">
            <CardContent className="flex items-center justify-between p-4">
              <div>
                <p className="text-sm font-semibold text-text-primary">
                  Security Findings
                </p>
                <p className="mt-0.5 text-xs text-text-secondary">
                  Inspect {scan.vulnerabilities_count} findings (Semgrep + AI)
                </p>
              </div>
              <ShieldAlert className="h-5 w-5 text-orange-400" aria-hidden="true" />
            </CardContent>
          </Card>
        </Link>

        <Link to={`/patches?scan_id=${scan.id}`} className="block group">
          <Card className="h-full transition-colors group-hover:border-border-strong">
            <CardContent className="flex items-center justify-between p-4">
              <div>
                <p className="text-sm font-semibold text-text-primary">
                  Patch Review
                </p>
                <p className="mt-0.5 text-xs text-text-secondary">
                  Review {scan.patches_count} proposed unified diffs
                </p>
              </div>
              <GitPullRequestDraft className="h-5 w-5 text-blue-400" aria-hidden="true" />
            </CardContent>
          </Card>
        </Link>

        <Link
          to={scan.has_report ? `/reports/${scan.id}` : '/reports'}
          className="block group"
        >
          <Card className="h-full transition-colors group-hover:border-border-strong">
            <CardContent className="flex items-center justify-between p-4">
              <div>
                <p className="text-sm font-semibold text-text-primary">
                  Final Security Report
                </p>
                <p className="mt-0.5 text-xs text-text-secondary">
                  {scan.has_report
                    ? 'View sandbox evidence & export Markdown'
                    : 'Available once scan completes'}
                </p>
              </div>
              <FileText className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            </CardContent>
          </Card>
        </Link>
      </div>

      {/* Metadata & Execution Errors */}
      <Card>
        <CardHeader
          title="Execution Metadata"
          description="Immutable backend timestamps, rulesets, and diagnostic error records."
        />
        <CardContent className="space-y-4 text-xs">
          <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <div>
              <dt className="text-text-muted">Full Scan UUID</dt>
              <dd className="mt-0.5 font-mono text-text-primary break-all">{scan.id}</dd>
            </div>
            <div>
              <dt className="text-text-muted">Repository</dt>
              <dd className="mt-0.5 font-mono">
                <Link
                  to={`/repositories/${scan.repository_id}`}
                  className="text-brand-primary hover:underline break-all"
                >
                  {scan.repository_id}
                </Link>
              </dd>
            </div>
            <div>
              <dt className="text-text-muted">Rulesets</dt>
              <dd className="mt-1 flex flex-wrap gap-1.5">
                {scan.rulesets.map((r) => (
                  <Badge key={r} tone="info">
                    {r}
                  </Badge>
                ))}
              </dd>
            </div>
            <div>
              <dt className="text-text-muted">Created At</dt>
              <dd className="mt-0.5 text-text-secondary">{formatDateTime(scan.created_at)}</dd>
            </div>
            <div>
              <dt className="text-text-muted">Started At</dt>
              <dd className="mt-0.5 text-text-secondary">{formatDateTime(scan.started_at)}</dd>
            </div>
            <div>
              <dt className="text-text-muted">Completed At</dt>
              <dd className="mt-0.5 text-text-secondary">{formatDateTime(scan.completed_at)}</dd>
            </div>
          </dl>

          {scan.execution_errors.length > 0 && (
            <div className="border-t border-border-subtle pt-4">
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-red-300">
                Execution Diagnostic Errors ({scan.execution_errors.length})
              </h3>
              <pre className="overflow-x-auto rounded-md border border-red-500/30 bg-bg-canvas p-3 font-mono text-xs text-red-200">
                {JSON.stringify(scan.execution_errors, null, 2)}
              </pre>
            </div>
          )}
        </CardContent>
      </Card>
    </section>
  );
}