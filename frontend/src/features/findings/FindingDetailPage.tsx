import { Link, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Bot,
  Code2,
  GitPullRequestDraft,
  ScanSearch,
  ShieldAlert,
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
  ReviewStatusBadge,
  SeverityBadge,
} from '@/components/ui';
import { findingService, patchService } from '@/services';
import type { VulnerabilityStatus } from '@/types';
import { formatDateTime, formatShortId } from '@/utils/formatters';

const TRIAGE_STATUSES: Array<{ value: VulnerabilityStatus; label: string }> = [
  { value: 'open', label: 'Open' },
  { value: 'verified', label: 'Verified' },
  { value: 'false_positive', label: 'False Positive' },
  { value: 'ignored', label: 'Ignored' },
  { value: 'resolved', label: 'Resolved' },
];

export function FindingDetailPage() {
  const { findingId = '' } = useParams<{ findingId: string }>();
  const queryClient = useQueryClient();

  const findingQuery = useQuery({
    queryKey: ['findings', findingId],
    queryFn: ({ signal }) => findingService.getById(findingId, signal),
    enabled: Boolean(findingId),
  });

  const patchesQuery = useQuery({
    queryKey: ['patches', { vulnerability_id: findingId }],
    queryFn: ({ signal }) =>
      patchService.list({ vulnerability_id: findingId, limit: 10, offset: 0 }, signal),
    enabled: Boolean(findingId),
  });

  const statusMutation = useMutation({
    mutationFn: (nextStatus: VulnerabilityStatus) =>
      findingService.updateStatus(findingId, { status: nextStatus }),
    onSuccess: (updated) => {
      queryClient.setQueryData(['findings', findingId], updated);
      void queryClient.invalidateQueries({
        queryKey: ['findings'],
        predicate: (q) => q.queryKey[1] !== findingId,
      });
    },
  });

  if (findingQuery.isLoading) {
    return <LoadingState message="Loading vulnerability evidence..." />;
  }

  if (findingQuery.isError || !findingQuery.data) {
    return (
      <ErrorAlert
        error={findingQuery.error}
        title="Finding not found"
        onRetry={() => void findingQuery.refetch()}
      />
    );
  }

  const finding = findingQuery.data;
  const relatedPatches = patchesQuery.data?.items ?? [];

  return (
    <section>
      <PageHeader
        title={finding.title}
        subtitle={`Rule ${finding.rule_id} • ${finding.file_path}:${finding.start_line}-${finding.end_line}`}
        breadcrumbs={[
          { label: 'Findings', to: '/findings' },
          { label: finding.vulnerability_key },
        ]}
        actions={
          <Link to={`/scans/${finding.scan_id}`}>
            <Button
              variant="secondary"
              leftIcon={<ScanSearch className="h-4 w-4" aria-hidden="true" />}
            >
              Parent Scan ({formatShortId(finding.scan_id)})
            </Button>
          </Link>
        }
      />

      {statusMutation.error && (
        <div className="mb-5">
          <ErrorAlert
            error={statusMutation.error}
            title="Failed to update finding triage status"
          />
        </div>
      )}

      {/* Triage Control Bar */}
      <Card className="mb-6">
        <CardContent className="flex flex-wrap items-center justify-between gap-4 p-4">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className="text-text-muted">Priority Rank:</span>
            <Badge tone="neutral">#{finding.priority_rank}</Badge>
            <span className="text-text-muted">Current Status:</span>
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
            {finding.is_likely_false_positive && (
              <Badge tone="info">AI Flagged: Likely False Positive</Badge>
            )}
          </div>

          <div className="flex items-center gap-2">
            <label
              htmlFor="finding-triage-select"
              className="text-xs font-medium text-text-secondary"
            >
              Update Triage:
            </label>
            <select
              id="finding-triage-select"
              value={finding.status}
              disabled={statusMutation.isPending}
              onChange={(e) =>
                statusMutation.mutate(e.target.value as VulnerabilityStatus)
              }
              className="rounded-md border border-border-strong bg-bg-canvas px-3 py-1.5 text-xs text-text-primary disabled:opacity-50"
            >
              {TRIAGE_STATUSES.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
        </CardContent>
      </Card>

      {/* Two-Column Explicit Separation: Verbatim Scanner Evidence vs AI Contextual Assessment */}
      <div className="mb-6 grid gap-6 lg:grid-cols-2">
        {/* Section 1: Verbatim Semgrep Scanner Evidence */}
        <Card>
          <CardHeader
            title="Verbatim Scanner Evidence (Semgrep)"
            description="Unmodified static analysis facts emitted directly by the scanner."
            actions={
              <Badge tone="neutral">
                <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                Static Tool
              </Badge>
            }
          />
          <CardContent className="space-y-4 text-xs">
            <dl className="grid gap-3 sm:grid-cols-2">
              <div>
                <dt className="text-text-muted">Scanner Severity</dt>
                <dd className="mt-1">
                  <SeverityBadge severity={finding.scanner_severity} />
                </dd>
              </div>
              <div>
                <dt className="text-text-muted">Scanner Confidence</dt>
                <dd className="mt-1 font-mono text-text-primary">
                  {finding.scanner_confidence}
                </dd>
              </div>
              <div>
                <dt className="text-text-muted">Rule ID</dt>
                <dd className="mt-1 font-mono text-text-primary break-all">
                  {finding.rule_id}
                </dd>
              </div>
              <div>
                <dt className="text-text-muted">CWE Classification</dt>
                <dd className="mt-1 font-mono text-text-primary">
                  {finding.cwe_id ?? 'Not specified'}
                </dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="text-text-muted">File & Line Range</dt>
                <dd className="mt-1 font-mono text-text-primary break-all">
                  {finding.file_path} (lines {finding.start_line}–{finding.end_line})
                </dd>
              </div>
              {finding.owasp_categories.length > 0 && (
                <div className="sm:col-span-2">
                  <dt className="text-text-muted">OWASP Categories</dt>
                  <dd className="mt-1 flex flex-wrap gap-1.5">
                    {finding.owasp_categories.map((cat) => (
                      <Badge key={cat} tone="info">
                        {cat}
                      </Badge>
                    ))}
                  </dd>
                </div>
              )}
            </dl>

            <div className="border-t border-border-subtle pt-4">
              <div className="mb-2 flex items-center gap-1.5 text-xs font-medium text-text-secondary">
                <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
                Captured Source Snippet
              </div>
              <pre className="overflow-x-auto rounded-md border border-border-subtle bg-bg-canvas p-3 font-mono text-xs leading-relaxed text-slate-200">
                {finding.code_snippet || '// No snippet captured'}
              </pre>
            </div>
          </CardContent>
        </Card>

        {/* Section 2: AI Contextual Assessment */}
        <Card>
          <CardHeader
            title="AI Contextual Assessment"
            description="Interpretive triage generated by CodeGuard SecurityAgent (verify before acting)."
            actions={
              <Badge tone="running">
                <Bot className="h-3 w-3" aria-hidden="true" />
                Source: {finding.analysis_source}
              </Badge>
            }
          />
          <CardContent className="space-y-4 text-xs">
            <dl className="grid gap-3 sm:grid-cols-2">
              <div>
                <dt className="text-text-muted">AI Assessed Severity</dt>
                <dd className="mt-1">
                  <SeverityBadge severity={finding.assessed_severity} />
                </dd>
              </div>
              <div>
                <dt className="text-text-muted">AI Assessed Confidence</dt>
                <dd className="mt-1 font-mono text-text-primary">
                  {finding.assessed_confidence}
                </dd>
              </div>
            </dl>

            {finding.false_positive_rationale && (
              <div className="rounded-md border border-sky-500/30 bg-sky-500/10 p-3 text-sky-200">
                <p className="font-semibold">False-Positive Rationale</p>
                <p className="mt-1 leading-relaxed">{finding.false_positive_rationale}</p>
              </div>
            )}

            <div>
              <h3 className="font-semibold text-text-primary">Technical Explanation</h3>
              <p className="mt-1 leading-relaxed text-text-secondary">
                {finding.technical_explanation}
              </p>
            </div>

            <div>
              <h3 className="font-semibold text-text-primary">Potential Security Impact</h3>
              <p className="mt-1 leading-relaxed text-text-secondary">
                {finding.potential_impact}
              </p>
            </div>

            {finding.affected_code_paths.length > 0 && (
              <div>
                <h3 className="font-semibold text-text-primary">Affected Code Paths</h3>
                <ul className="mt-1.5 space-y-1 font-mono text-text-secondary">
                  {finding.affected_code_paths.map((p) => (
                    <li key={p} className="rounded bg-bg-elevated/60 px-2.5 py-1">
                      {p}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <div>
              <h3 className="font-semibold text-text-primary">Recommended Remediation</h3>
              <p className="mt-1 leading-relaxed text-text-secondary">
                {finding.recommended_remediation}
              </p>
            </div>

            <p className="border-t border-border-subtle pt-3 text-[11px] text-text-muted">
              Recorded at {formatDateTime(finding.created_at)}
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Linked Remediation Patches */}
      <Card>
        <CardHeader
          title="Associated Proposed Patches"
          description="Remediation diffs generated for this vulnerability awaiting human review."
        />
        <CardContent>
          {patchesQuery.isLoading ? (
            <LoadingState message="Checking associated patches..." />
          ) : relatedPatches.length === 0 ? (
            <p className="text-xs text-text-secondary">
              No automated patch attempts were generated for this finding during the scan.
            </p>
          ) : (
            <div className="space-y-2">
              {relatedPatches.map((patch) => (
                <div
                  key={patch.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border-subtle bg-bg-elevated/40 px-4 py-3 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-2.5">
                    <GitPullRequestDraft
                      className="h-4 w-4 text-blue-400"
                      aria-hidden="true"
                    />
                    <span className="font-mono font-medium text-text-primary">
                      {patch.file_path}
                    </span>
                    <Badge tone="neutral">Attempt #{patch.attempt_number}</Badge>
                    <ReviewStatusBadge status={patch.review_status} />
                    <span className="font-mono text-emerald-300">+{patch.lines_added}</span>
                    <span className="font-mono text-red-300">-{patch.lines_removed}</span>
                  </div>
                  <Link
                    to={`/patches/${patch.id}`}
                    className="font-medium text-brand-primary hover:underline"
                  >
                    Inspect Diff & Review
                  </Link>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </section>
  );
}