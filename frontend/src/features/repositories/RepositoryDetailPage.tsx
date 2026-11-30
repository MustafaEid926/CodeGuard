import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Play, ShieldCheck } from 'lucide-react';
import { PageHeader } from '@/components/layout';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  EmptyState,
  ErrorAlert,
  LoadingState,
  Modal,
  ScanStatusBadge,
  ValidationStatusBadge,
} from '@/components/ui';
import { repositoryService, scanService } from '@/services';
import { formatDateTime, formatShortId } from '@/utils/formatters';

export function RepositoryDetailPage() {
  const { repositoryId = '' } = useParams<{ repositoryId: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const [scanModalOpen, setScanModalOpen] = useState(false);
  const [rulesetsInput, setRulesetsInput] = useState('p/security-audit');
  const [maxRetries, setMaxRetries] = useState(2);

  const repoQuery = useQuery({
    queryKey: ['repositories', repositoryId],
    queryFn: ({ signal }) => repositoryService.getById(repositoryId, signal),
    enabled: Boolean(repositoryId),
  });

  const scansQuery = useQuery({
    queryKey: ['scans', { repository_id: repositoryId }],
    queryFn: ({ signal }) =>
      scanService.list({ repository_id: repositoryId, limit: 20, offset: 0 }, signal),
    enabled: Boolean(repositoryId),
  });

  const startScanMutation = useMutation({
    mutationFn: scanService.create,
    onSuccess: (createdScan) => {
      setScanModalOpen(false);
      void queryClient.invalidateQueries({ queryKey: ['scans'] });
      navigate(`/scans/${createdScan.id}`);
    },
  });

  if (repoQuery.isLoading) {
    return <LoadingState message="Loading repository metadata..." />;
  }

  if (repoQuery.isError || !repoQuery.data) {
    return (
      <ErrorAlert
        error={repoQuery.error}
        title="Repository not found"
        onRetry={() => void repoQuery.refetch()}
      />
    );
  }

  const repo = repoQuery.data;

  const handleConfirmStartScan = () => {
    const parsedRulesets = rulesetsInput
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    startScanMutation.mutate({
      repository_id: repo.id,
      rulesets: parsedRulesets.length > 0 ? parsedRulesets : ['p/security-audit'],
      max_retries: maxRetries,
    });
  };

  return (
    <section>
      <PageHeader
        title={repo.name}
        subtitle="Repository metadata, detected test runners, and security scan history."
        breadcrumbs={[
          { label: 'Repositories', to: '/repositories' },
          { label: repo.name },
        ]}
        actions={
          <Button
            leftIcon={<Play className="h-4 w-4" aria-hidden="true" />}
            onClick={() => setScanModalOpen(true)}
          >
            Start Security Scan
          </Button>
        }
      />

      <div className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Source Method</span>
            <p className="mt-1.5 text-sm font-semibold text-text-primary">
              {repo.source_type === 'zip_upload' ? 'ZIP Upload' : 'HTTPS Git Clone'}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Primary Language</span>
            <p className="mt-1.5 font-mono text-sm font-semibold text-text-primary">
              {repo.primary_language ?? 'Unknown'}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Indexed Files</span>
            <p className="mt-1.5 text-sm font-semibold text-text-primary">
              {repo.total_files}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <span className="text-xs text-text-muted">Test Frameworks</span>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {repo.test_frameworks.length > 0 ? (
                repo.test_frameworks.map((fw) => (
                  <Badge key={fw} tone="info">
                    {fw}
                  </Badge>
                ))
              ) : (
                <span className="text-xs text-text-secondary">None detected</span>
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader
          title="Scan History"
          description="Previous and active CodeGuard audits targeting this repository."
        />
        <CardContent className="p-0">
          {scansQuery.isLoading ? (
            <div className="p-5">
              <LoadingState message="Loading scan history..." />
            </div>
          ) : !scansQuery.data || scansQuery.data.items.length === 0 ? (
            <div className="p-5">
              <EmptyState
                title="No scans for this repository"
                description="Start a security scan to run Semgrep static analysis, RAG guidance retrieval, patch generation, and sandboxed tests."
                action={
                  <Button size="sm" onClick={() => setScanModalOpen(true)}>
                    Start First Scan
                  </Button>
                }
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border-subtle bg-bg-elevated/50 text-xs uppercase tracking-wider text-text-muted">
                  <tr>
                    <th className="px-4 py-3 font-medium">Scan ID</th>
                    <th className="px-4 py-3 font-medium">Status</th>
                    <th className="px-4 py-3 font-medium">Validation</th>
                    <th className="px-4 py-3 font-medium">Attempts</th>
                    <th className="px-4 py-3 font-medium">Created</th>
                    <th className="px-4 py-3 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle">
                  {scansQuery.data.items.map((scan) => (
                    <tr key={scan.id} className="hover:bg-bg-elevated/40">
                      <td className="px-4 py-3 font-mono text-xs text-text-primary">
                        {formatShortId(scan.id)}
                      </td>
                      <td className="px-4 py-3">
                        <ScanStatusBadge status={scan.status} />
                      </td>
                      <td className="px-4 py-3">
                        <ValidationStatusBadge status={scan.validation_status} />
                      </td>
                      <td className="px-4 py-3 text-xs text-text-secondary">
                        {scan.attempts_made} (retries: {scan.retry_count}/{scan.max_retries})
                      </td>
                      <td className="px-4 py-3 text-xs text-text-secondary">
                        {formatDateTime(scan.created_at)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <Link
                          to={`/scans/${scan.id}`}
                          className="text-xs font-medium text-brand-primary hover:underline"
                        >
                          Open Scan
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      <Modal
        open={scanModalOpen}
        onClose={() => setScanModalOpen(false)}
        title="Confirm Security Scan"
        description="Scans run asynchronously in isolated Docker sandboxes and may take several minutes depending on repository size."
        footer={
          <>
            <Button
              variant="ghost"
              onClick={() => setScanModalOpen(false)}
              disabled={startScanMutation.isPending}
            >
              Cancel
            </Button>
            <Button
              isLoading={startScanMutation.isPending}
              onClick={handleConfirmStartScan}
              leftIcon={<ShieldCheck className="h-4 w-4" aria-hidden="true" />}
            >
              Start Scan
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          {startScanMutation.error && (
            <ErrorAlert
              error={startScanMutation.error}
              title="Unable to start scan"
            />
          )}

          <div className="rounded-md border border-blue-500/30 bg-blue-500/10 p-3 text-xs text-blue-200">
            Your original ingested repository is never modified. All candidate patches
            are validated on temporary copies inside network-disabled containers.
          </div>

          <div>
            <label
              htmlFor="scan-rulesets"
              className="block text-xs font-medium text-text-secondary"
            >
              Semgrep Rulesets (comma-separated)
            </label>
            <input
              id="scan-rulesets"
              type="text"
              value={rulesetsInput}
              onChange={(e) => setRulesetsInput(e.target.value)}
              className="mt-1 w-full rounded-md border border-border-strong bg-bg-canvas px-3 py-2 font-mono text-xs text-text-primary"
            />
          </div>

          <div>
            <label
              htmlFor="scan-max-retries"
              className="block text-xs font-medium text-text-secondary"
            >
              Max Automated Repair Retries (0–3)
            </label>
            <input
              id="scan-max-retries"
              type="number"
              min={0}
              max={3}
              value={maxRetries}
              onChange={(e) => setMaxRetries(Number(e.target.value))}
              className="mt-1 w-28 rounded-md border border-border-strong bg-bg-canvas px-3 py-2 text-sm text-text-primary"
            />
          </div>
        </div>
      </Modal>
    </section>
  );
}
