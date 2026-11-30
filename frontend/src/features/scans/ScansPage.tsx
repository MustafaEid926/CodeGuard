import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { RefreshCw, ScanSearch } from 'lucide-react';
import { PageHeader } from '@/components/layout';
import {
  Button,
  Card,
  CardContent,
  EmptyState,
  ErrorAlert,
  LoadingState,
  ScanStatusBadge,
  ValidationStatusBadge,
} from '@/components/ui';
import { scanService } from '@/services';
import { formatDateTime, formatShortId } from '@/utils/formatters';

const STATUS_FILTERS = ['', 'pending', 'running', 'completed', 'failed', 'cancelled'] as const;

export function ScansPage() {
  const [statusFilter, setStatusFilter] = useState<string>('');

  const scansQuery = useQuery({
    queryKey: ['scans', { status: statusFilter || undefined, limit: 50, offset: 0 }],
    queryFn: ({ signal }) =>
      scanService.list(
        { status: statusFilter || undefined, limit: 50, offset: 0 },
        signal,
      ),
  });

  return (
    <section>
      <PageHeader
        title="Security Scans"
        subtitle="Track queued, active, and completed CodeGuard multi-agent security audits."
        actions={
          <Button
            variant="secondary"
            leftIcon={<RefreshCw className="h-4 w-4" aria-hidden="true" />}
            onClick={() => void scansQuery.refetch()}
          >
            Refresh
          </Button>
        }
      />

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <span className="text-xs font-medium text-text-muted">Filter by status:</span>
        {STATUS_FILTERS.map((st) => (
          <Button
            key={st || 'all'}
            size="sm"
            variant={statusFilter === st ? 'primary' : 'secondary'}
            onClick={() => setStatusFilter(st)}
          >
            {st ? st.charAt(0).toUpperCase() + st.slice(1) : 'All'}
          </Button>
        ))}
      </div>

      {scansQuery.isError && (
        <div className="mb-4">
          <ErrorAlert
            error={scansQuery.error}
            title="Failed to load scans"
            onRetry={() => void scansQuery.refetch()}
          />
        </div>
      )}

      {scansQuery.isLoading ? (
        <LoadingState message="Loading scan history..." />
      ) : !scansQuery.data || scansQuery.data.items.length === 0 ? (
        <EmptyState
          icon={<ScanSearch className="h-5 w-5" aria-hidden="true" />}
          title="No matching scans found"
          description="Select a repository and start a new security scan to see execution telemetry here."
          action={
            <Link to="/repositories">
              <Button size="sm">Browse Repositories</Button>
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
                    <th className="px-4 py-3 font-medium">Repository</th>
                    <th className="px-4 py-3 font-medium">Status</th>
                    <th className="px-4 py-3 font-medium">Validation</th>
                    <th className="px-4 py-3 font-medium">Rulesets</th>
                    <th className="px-4 py-3 font-medium">Created</th>
                    <th className="px-4 py-3 text-right font-medium">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle">
                  {scansQuery.data.items.map((scan) => (
                    <tr key={scan.id} className="hover:bg-bg-elevated/40">
                      <td className="px-4 py-3 font-mono text-xs text-text-primary">
                        {formatShortId(scan.id)}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-text-secondary">
                        <Link
                          to={`/repositories/${scan.repository_id}`}
                          className="hover:text-brand-primary hover:underline"
                        >
                          {formatShortId(scan.repository_id)}
                        </Link>
                      </td>
                      <td className="px-4 py-3">
                        <ScanStatusBadge status={scan.status} />
                      </td>
                      <td className="px-4 py-3">
                        <ValidationStatusBadge status={scan.validation_status} />
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-text-secondary">
                        {scan.rulesets.join(', ') || '—'}
                      </td>
                      <td className="px-4 py-3 text-xs text-text-secondary">
                        {formatDateTime(scan.created_at)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <Link
                          to={`/scans/${scan.id}`}
                          className="text-xs font-medium text-brand-primary hover:underline"
                        >
                          Inspect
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
