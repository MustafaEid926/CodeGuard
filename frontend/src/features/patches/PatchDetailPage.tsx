import { useState, type FormEvent } from 'react';
import { Link, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Bot,
  CheckCircle2,
  FileText,
  FlaskConical,
  ShieldAlert,
  XCircle,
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
  ValidationStatusBadge,
} from '@/components/ui';
import { patchService, reportService } from '@/services';
import type { PatchReviewDecision } from '@/types';
import { formatDateTime, formatDuration, formatShortId } from '@/utils/formatters';
import { UnifiedDiffViewer } from './UnifiedDiffViewer';

export function PatchDetailPage() {
  const { patchId = '' } = useParams<{ patchId: string }>();
  const queryClient = useQueryClient();

  const [decision, setDecision] = useState<PatchReviewDecision>('approved');
  const [reviewedBy, setReviewedBy] = useState('');
  const [reviewNotes, setReviewNotes] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  const patchQuery = useQuery({
    queryKey: ['patches', patchId],
    queryFn: ({ signal }) => patchService.getById(patchId, signal),
    enabled: Boolean(patchId),
  });

  const scanId = patchQuery.data?.scan_id ?? '';
  const reportQuery = useQuery({
    queryKey: ['reports', 'scan', scanId],
    queryFn: ({ signal }) => reportService.getByScanId(scanId, signal),
    enabled: Boolean(scanId),
    retry: false,
  });

  const reviewMutation = useMutation({
    mutationFn: (payload: {
      decision: PatchReviewDecision;
      reviewed_by: string;
      review_notes?: string | null;
    }) => patchService.review(patchId, payload),
    onSuccess: (updated) => {
      queryClient.setQueryData(['patches', patchId], updated);
      void queryClient.invalidateQueries({
        queryKey: ['patches'],
        predicate: (q) => q.queryKey[1] !== patchId,
      });
      void queryClient.invalidateQueries({ queryKey: ['findings'] });
    },
  });

  if (patchQuery.isLoading) {
    return <LoadingState message="Loading proposed patch and diff..." />;
  }

  if (patchQuery.isError || !patchQuery.data) {
    return (
      <ErrorAlert
        error={patchQuery.error}
        title="Patch not found"
        onRetry={() => void patchQuery.refetch()}
      />
    );
  }

  const patch = patchQuery.data;
  const isReviewed = patch.review_status !== 'pending_review';
  const testResults = reportQuery.data?.test_results ?? [];

  const handleReviewSubmit = (event: FormEvent) => {
    event.preventDefault();
    setFormError(null);

    if (reviewedBy.trim().length < 2) {
      setFormError('Enter your name or email (at least 2 characters) for audit attribution.');
      return;
    }

    reviewMutation.mutate({
      decision,
      reviewed_by: reviewedBy.trim(),
      review_notes: reviewNotes.trim() || null,
    });
  };

  return (
    <section>
      <PageHeader
        title={`Patch for ${patch.file_path}`}
        subtitle="Human-in-the-Loop review: CodeGuard never auto-merges or modifies your original repository."
        breadcrumbs={[
          { label: 'Patch Review', to: '/patches' },
          { label: formatShortId(patch.id) },
        ]}
        actions={
          <>
            <Link to={`/findings/${patch.vulnerability_id}`}>
              <Button
                variant="secondary"
                leftIcon={<ShieldAlert className="h-4 w-4" aria-hidden="true" />}
              >
                Target Finding
              </Button>
            </Link>
            <Link to={`/reports/${patch.scan_id}`}>
              <Button
                variant="secondary"
                leftIcon={<FileText className="h-4 w-4" aria-hidden="true" />}
              >
                Full Report
              </Button>
            </Link>
          </>
        }
      />

      {/* Status & Integrity Bar */}
      <div className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Sandbox Validation</span>
            <div className="mt-2">
              <ValidationStatusBadge status={patch.validation_status} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Human Review Status</span>
            <div className="mt-2">
              <ReviewStatusBadge status={patch.review_status} />
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Patch Scope</span>
            <p className="mt-1.5 font-mono text-sm font-semibold">
              <span className="text-emerald-300">+{patch.lines_added}</span>{' '}
              <span className="text-red-300">-{patch.lines_removed}</span>{' '}
              <span className="text-xs font-normal text-text-muted">
                ({patch.hunks_applied} hunks)
              </span>
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Attempt & Generation</span>
            <p className="mt-1.5 text-sm font-semibold text-text-primary">
              Attempt #{patch.attempt_number}{' '}
              <span className="text-xs font-normal text-text-secondary">
                ({patch.generation_status})
              </span>
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Unified Diff Viewer (strictly separate from AI narrative) */}
      <div className="mb-6">
        <h2 className="mb-2 text-xs font-semibold uppercase tracking-wider text-text-muted">
          Proposed Unified Diff
        </h2>
        <UnifiedDiffViewer diff={patch.unified_diff} filePath={patch.file_path} />
      </div>

      <div className="mb-6 grid gap-6 lg:grid-cols-2">
        {/* AI Remediation Explanation & Citations */}
        <Card>
          <CardHeader
            title="AI Remediation Rationale"
            description="Generated separately from the unified diff; review diff lines directly."
            actions={
              <Badge tone="running">
                <Bot className="h-3 w-3" aria-hidden="true" />
                RepairAgent
              </Badge>
            }
          />
          <CardContent className="space-y-4 text-xs">
            <div>
              <h3 className="font-semibold text-text-primary">Change Summary</h3>
              <p className="mt-1 leading-relaxed text-text-secondary">
                {patch.explanation}
              </p>
            </div>
            <div>
              <h3 className="font-semibold text-text-primary">
                Expected Security Improvement
              </h3>
              <p className="mt-1 leading-relaxed text-text-secondary">
                {patch.expected_security_improvement}
              </p>
            </div>

            {patch.source_references.length > 0 && (
              <div>
                <h3 className="font-semibold text-text-primary">
                  Retrieved Knowledge Citations ({patch.source_references.length})
                </h3>
                <ul className="mt-1.5 space-y-1 font-mono text-text-secondary">
                  {patch.source_references.map((ref, idx) => (
                    <li
                      key={idx}
                      className="rounded bg-bg-elevated/60 px-2.5 py-1.5 break-all"
                    >
                      {String(
                        ref.title ?? ref.document_id ?? ref.source ?? JSON.stringify(ref),
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {(patch.original_sha256 || patch.patched_sha256) && (
              <div className="border-t border-border-subtle pt-3 font-mono text-[11px] text-text-muted space-y-1">
                {patch.original_sha256 && (
                  <p className="break-all">Original SHA-256: {patch.original_sha256}</p>
                )}
                {patch.patched_sha256 && (
                  <p className="break-all">Patched SHA-256: {patch.patched_sha256}</p>
                )}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Human-in-the-Loop Decision Panel */}
        <Card>
          <CardHeader
            title="Human-in-the-Loop Decision"
            description="Record approval or rejection for audit history. No automatic merge occurs in v1."
          />
          <CardContent>
            {isReviewed ? (
              <div className="space-y-3 text-xs">
                <div className="flex items-center gap-2">
                  {patch.review_status === 'approved' ? (
                    <CheckCircle2
                      className="h-5 w-5 text-emerald-400"
                      aria-hidden="true"
                    />
                  ) : (
                    <XCircle className="h-5 w-5 text-red-400" aria-hidden="true" />
                  )}
                  <span className="text-sm font-semibold text-text-primary">
                    Patch {patch.review_status === 'approved' ? 'Approved' : 'Rejected'}
                  </span>
                </div>
                <dl className="space-y-2 rounded-md border border-border-subtle bg-bg-elevated/40 p-3">
                  <div>
                    <dt className="text-text-muted">Reviewed By</dt>
                    <dd className="mt-0.5 font-mono text-text-primary">
                      {patch.reviewed_by ?? '—'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-text-muted">Reviewed At</dt>
                    <dd className="mt-0.5 text-text-secondary">
                      {formatDateTime(patch.reviewed_at)}
                    </dd>
                  </div>
                  {patch.review_notes && (
                    <div>
                      <dt className="text-text-muted">Review Notes</dt>
                      <dd className="mt-0.5 text-text-secondary">{patch.review_notes}</dd>
                    </div>
                  )}
                </dl>
              </div>
            ) : (
              <form onSubmit={handleReviewSubmit} className="space-y-4">
                {formError && (
                  <ErrorAlert error={new Error(formError)} title="Validation error" />
                )}
                {reviewMutation.error && (
                  <ErrorAlert
                    error={reviewMutation.error}
                    title="Review submission failed"
                  />
                )}

                <fieldset>
                  <legend className="text-xs font-medium text-text-secondary">
                    Review Decision
                  </legend>
                  <div className="mt-2 grid grid-cols-2 gap-2">
                    <label className="flex items-center gap-2 rounded-md border border-border-strong bg-bg-canvas px-3 py-2 text-xs text-text-primary cursor-pointer">
                      <input
                        type="radio"
                        name="patch-decision"
                        value="approved"
                        checked={decision === 'approved'}
                        onChange={() => setDecision('approved')}
                        className="accent-emerald-500"
                      />
                      Approve Patch
                    </label>
                    <label className="flex items-center gap-2 rounded-md border border-border-strong bg-bg-canvas px-3 py-2 text-xs text-text-primary cursor-pointer">
                      <input
                        type="radio"
                        name="patch-decision"
                        value="rejected"
                        checked={decision === 'rejected'}
                        onChange={() => setDecision('rejected')}
                        className="accent-red-500"
                      />
                      Reject Patch
                    </label>
                  </div>
                </fieldset>

                <div>
                  <label
                    htmlFor="patch-reviewer-input"
                    className="block text-xs font-medium text-text-secondary"
                  >
                    Reviewer Attribution <span className="text-red-400">*</span>
                  </label>
                  <input
                    id="patch-reviewer-input"
                    type="text"
                    value={reviewedBy}
                    onChange={(e) => setReviewedBy(e.target.value)}
                    placeholder="security.lead@codeguard.local"
                    className="mt-1 w-full rounded-md border border-border-strong bg-bg-canvas px-3 py-2 text-xs text-text-primary placeholder:text-text-muted"
                    required
                  />
                </div>

                <div>
                  <label
                    htmlFor="patch-review-notes"
                    className="block text-xs font-medium text-text-secondary"
                  >
                    Review Notes (optional)
                  </label>
                  <textarea
                    id="patch-review-notes"
                    rows={3}
                    value={reviewNotes}
                    onChange={(e) => setReviewNotes(e.target.value)}
                    placeholder="Document verification reasoning before applying externally..."
                    className="mt-1 w-full rounded-md border border-border-strong bg-bg-canvas px-3 py-2 text-xs text-text-primary placeholder:text-text-muted"
                  />
                </div>

                <Button
                  type="submit"
                  variant={decision === 'approved' ? 'primary' : 'danger'}
                  isLoading={reviewMutation.isPending}
                >
                  {decision === 'approved'
                    ? 'Submit Approval Decision'
                    : 'Submit Rejection Decision'}
                </Button>
              </form>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Sandbox Validation Test Evidence */}
      <Card>
        <CardHeader
          title="Baseline & Post-Patch Sandbox Test Evidence"
          description="Executed inside ephemeral network-disabled containers against temporary workspace copies."
          actions={
            <FlaskConical className="h-4 w-4 text-text-muted" aria-hidden="true" />
          }
        />
        <CardContent>
          {reportQuery.isLoading ? (
            <LoadingState message="Loading sandbox test evidence..." />
          ) : testResults.length === 0 ? (
            <p className="text-xs text-text-secondary">
              No sandbox test results recorded for this scan yet.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border-subtle text-text-muted uppercase tracking-wider">
                  <tr>
                    <th className="py-2 pr-4 font-medium">Suite</th>
                    <th className="py-2 pr-4 font-medium">Runner</th>
                    <th className="py-2 pr-4 font-medium">Status</th>
                    <th className="py-2 pr-4 font-medium">Counts</th>
                    <th className="py-2 pr-4 font-medium">Exit Code</th>
                    <th className="py-2 font-medium">Duration</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle">
                  {testResults.map((tr) => (
                    <tr key={tr.id}>
                      <td className="py-2.5 pr-4 font-semibold uppercase text-text-primary">
                        {tr.suite_kind}
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-text-secondary">
                        {tr.runner}
                      </td>
                      <td className="py-2.5 pr-4">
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
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-text-secondary">
                        {tr.passed_count} passed / {tr.failed_count} failed /{' '}
                        {tr.skipped_count} skipped
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-text-secondary">
                        {tr.exit_code}
                      </td>
                      <td className="py-2.5 font-mono text-text-secondary">
                        {formatDuration(tr.duration_seconds)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </section>
  );
}