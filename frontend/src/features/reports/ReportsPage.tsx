import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { FileText, RefreshCw } from 'lucide-react';
import { PageHeader } from '@/components/layout';
import {
  Badge,
  Button,
  Card,
  CardContent,
  EmptyState,
  ErrorAlert,
  LoadingState,
  ValidationStatusBadge,
} from '@/components/ui';
import { reportService } from '@/services';
import { formatDateTime, formatShortId } from '@/utils/formatters';

const VALIDATION_FILTERS = [
  '',
  'Verified',
  'Failed',
  'Unverified',
  'NoActionableFindings',
] as const;

export function ReportsPage() {
  const [validationFilter, setValidationFilter] = useState<string>('');

  const reportsQuery = useQuery({
    queryKey: [
      'reports',
      { validation_status: validationFilter || undefined, limit: 50, offset: 0 },
    ],
    queryFn: ({ signal }) =>
      reportService.list(
        {
          validation_status: validationFilter || undefined,
          limit: 50,
          offset: 0,
        },
        signal,
      ),
  });

  const items = reportsQuery.data?.items ?? [];

  return (
    <section>
      <PageHeader
        title="Security Reports"
        subtitle="Auditable remediation summaries with sandbox verification evidence and Markdown export."
        actions={
          <Button
            variant="secondary"
            leftIcon={<RefreshCw className="h-4 w-4" aria-hidden="true" />}
            onClick={() => void reportsQuery.refetch()}
          >
            Refresh
          </Button>
        }
      />

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <span className="text-xs font-medium text-text-muted">Validation status:</span>
        {VALIDATION_FILTERS.map((st) => (
          <Button
            key={st || 'all'}
            size="sm"
            variant={validationFilter === st ? 'primary' : 'secondary'}
            onClick={() => setValidationFilter(st)}
          >
            {st || 'All'}
          </Button>
        ))}
      </div>

      {reportsQuery.isError && (
        <div className="mb-4">
          <ErrorAlert
            error={reportsQuery.error}
            title="Failed to load security reports"
            onRetry={() => void reportsQuery.refetch()}
          />
        </div>
      )}

      {reportsQuery.isLoading ? (
        <LoadingState message="Loading security reports..." />
      ) : items.length === 0 ? (
        <EmptyState
          icon={<FileText className="h-5 w-5" aria-hidden="true" />}
          title="No security reports generated yet"
          description="Completed scans automatically generate an evidence-based security report."
          action={
            <Link to="/scans">
              <Button size="sm">View Scans</Button>
            </Link>
          }
        />
      ) : (
        <Card>
          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border-subtle bg-bg-elevated/50 text-xs uppercase tracking-wider text-text-muted">
                  <tr>
                    <th className="px-4 py-3 font-medium">Scan ID</th>
                    <th className="px-4 py-3 font-medium">Validation</th>
                    <th className="px-4 py-3 font-medium">Safeguards</th>
                    <th className="px-4 py-3 font-medium">Attempts</th>
                    <th className="px-4 py-3 font-medium">Generated</th>
                    <th className="px-4 py-3 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle">
                  {items.map((report) => (
                    <tr
                      key={report.id}
                      className="hover:bg-bg-elevated/40 transition-colors"
                    >
                      <td className="px-4 py-3 font-mono text-xs text-text-primary">
                        {formatShortId(report.scan_id)}
                      </td>
                      <td className="px-4 py-3">
                        <ValidationStatusBadge status={report.validation_status} />
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap gap-1.5">
                          {report.human_review_required && (
                            <Badge tone="medium">Human Review Required</Badge>
                          )}
                          {!report.original_repository_modified && (
                            <Badge tone="verified">Original Repo Untouched</Badge>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-xs text-text-secondary">
                        {report.attempts_made} (retries: {report.retry_count}/
                        {report.max_retries})
                      </td>
                      <td className="px-4 py-3 text-xs text-text-secondary">
                        {formatDateTime(report.created_at)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <Link
                          to={`/reports/${report.scan_id}`}
                          className="text-xs font-medium text-brand-primary hover:underline"
                        >
                          Open Report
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