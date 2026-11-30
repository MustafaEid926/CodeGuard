import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Filter, GitPullRequestDraft, RefreshCw, X } from 'lucide-react';
import { PageHeader } from '@/components/layout';
import {
  Badge,
  Button,
  Card,
  CardContent,
  EmptyState,
  ErrorAlert,
  LoadingState,
  ReviewStatusBadge,
  ValidationStatusBadge,
} from '@/components/ui';
import { patchService } from '@/services';
import { formatDateTime, formatShortId } from '@/utils/formatters';

const REVIEW_FILTERS = ['', 'pending_review', 'approved', 'rejected'] as const;

export function PatchesPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const scanIdParam = searchParams.get('scan_id')?.trim() || '';
  const [reviewStatus, setReviewStatus] = useState<string>('');

  const patchesQuery = useQuery({
    queryKey: [
      'patches',
      {
        scan_id: scanIdParam || undefined,
        review_status: reviewStatus || undefined,
        limit: 50,
        offset: 0,
      },
    ],
    queryFn: ({ signal }) =>
      patchService.list(
        {
          scan_id: scanIdParam || undefined,
          review_status: reviewStatus || undefined,
          limit: 50,
          offset: 0,
        },
        signal,
      ),
  });

  const items = patchesQuery.data?.items ?? [];

  const clearScanFilter = () => {
    const next = new URLSearchParams(searchParams);
    next.delete('scan_id');
    setSearchParams(next);
  };

  return (
    <section>
      <PageHeader
        title="Patch Review"
        subtitle="Review sandbox-validated unified diffs and record explicit Human-in-the-Loop decisions."
        actions={
          <Button
            variant="secondary"
            leftIcon={<RefreshCw className="h-4 w-4" aria-hidden="true" />}
            onClick={() => void patchesQuery.refetch()}
          >
            Refresh
          </Button>
        }
      />

      {scanIdParam && (
        <div className="mb-4 flex items-center justify-between gap-2 rounded-lg border border-blue-500/30 bg-blue-500/10 px-4 py-2.5 text-xs text-blue-200">
          <span className="inline-flex items-center gap-2">
            <Filter className="h-3.5 w-3.5" aria-hidden="true" />
            Filtered by Scan{' '}
            <Link
              to={`/scans/${scanIdParam}`}
              className="font-mono font-semibold underline"
            >
              {formatShortId(scanIdParam)}
            </Link>
          </span>
          <button
            type="button"
            onClick={clearScanFilter}
            className="inline-flex items-center gap-1 rounded px-2 py-0.5 hover:bg-blue-500/20 cursor-pointer"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
            Show All
          </button>
        </div>
      )}

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <span className="text-xs font-medium text-text-muted">Review status:</span>
        {REVIEW_FILTERS.map((st) => (
          <Button
            key={st || 'all'}
            size="sm"
            variant={reviewStatus === st ? 'primary' : 'secondary'}
            onClick={() => setReviewStatus(st)}
          >
            {st ? st.replace('_', ' ') : 'All'}
          </Button>
        ))}
      </div>

      {patchesQuery.isError && (
        <div className="mb-4">
          <ErrorAlert
            error={patchesQuery.error}
            title="Failed to load patches"
            onRetry={() => void patchesQuery.refetch()}
          />
        </div>
      )}

      {patchesQuery.isLoading ? (
        <LoadingState message="Loading proposed security patches..." />
      ) : items.length === 0 ? (
        <EmptyState
          icon={<GitPullRequestDraft className="h-5 w-5" aria-hidden="true" />}
          title="No patches available for review"
          description="When a security scan generates remediation candidates, they appear here for manual inspection."
        />
      ) : (
        <Card>
          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border-subtle bg-bg-elevated/50 text-xs uppercase tracking-wider text-text-muted">
                  <tr>
                    <th className="px-4 py-3 font-medium">Target File</th>
                    <th className="px-4 py-3 font-medium">Diff Scope</th>
                    <th className="px-4 py-3 font-medium">Validation</th>
                    <th className="px-4 py-3 font-medium">Human Review</th>
                    <th className="px-4 py-3 font-medium">Created</th>
                    <th className="px-4 py-3 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle">
                  {items.map((patch) => (
                    <tr
                      key={patch.id}
                      className="hover:bg-bg-elevated/40 transition-colors"
                    >
                      <td className="px-4 py-3">
                        <Link
                          to={`/patches/${patch.id}`}
                          className="font-mono text-xs font-medium text-text-primary hover:text-brand-primary"
                        >
                          {patch.file_path}
                        </Link>
                        <div className="mt-1 flex items-center gap-2 text-[11px] text-text-muted">
                          <Badge tone="neutral">Attempt #{patch.attempt_number}</Badge>
                          <span>Scan {formatShortId(patch.scan_id)}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs">
                        <span className="text-emerald-300">+{patch.lines_added}</span>
                        <span className="mx-1.5 text-text-muted">/</span>
                        <span className="text-red-300">-{patch.lines_removed}</span>
                        <span className="ml-2 text-text-muted">
                          ({patch.hunks_applied} hunks)
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <ValidationStatusBadge status={patch.validation_status} />
                      </td>
                      <td className="px-4 py-3">
                        <ReviewStatusBadge status={patch.review_status} />
                      </td>
                      <td className="px-4 py-3 text-xs text-text-secondary">
                        {formatDateTime(patch.created_at)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <Link
                          to={`/patches/${patch.id}`}
                          className="text-xs font-medium text-brand-primary hover:underline"
                        >
                          Review Diff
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