import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { FolderGit2, Plus, Trash2 } from 'lucide-react';
import { PageHeader } from '@/components/layout';
import {
  Badge,
  Button,
  Card,
  CardContent,
  EmptyState,
  ErrorAlert,
  LoadingState,
  Modal,
} from '@/components/ui';
import { repositoryService } from '@/services';
import type { RepositorySummary } from '@/types';
import { formatDateTime } from '@/utils/formatters';
import { RepositoryIntakeModal } from './RepositoryIntakeModal';

export function RepositoriesPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const [intakeOpen, setIntakeOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<RepositorySummary | null>(null);

  const reposQuery = useQuery({
    queryKey: ['repositories', { limit: 50, offset: 0 }],
    queryFn: ({ signal }) => repositoryService.list({ limit: 50, offset: 0 }, signal),
  });

  const deleteMutation = useMutation({
    mutationFn: (repositoryId: string) => repositoryService.delete(repositoryId),
    onSuccess: () => {
      setDeleteTarget(null);
      void queryClient.invalidateQueries({ queryKey: ['repositories'] });
    },
  });

  return (
    <section>
      <PageHeader
        title="Repositories"
        subtitle="Manage target codebases ingested via ZIP upload or HTTPS Git clone."
        actions={
          <Button
            leftIcon={<Plus className="h-4 w-4" aria-hidden="true" />}
            onClick={() => setIntakeOpen(true)}
          >
            Add Repository
          </Button>
        }
      />

      {reposQuery.isError && (
        <div className="mb-4">
          <ErrorAlert
            error={reposQuery.error}
            title="Failed to load repositories"
            onRetry={() => void reposQuery.refetch()}
          />
        </div>
      )}

      {reposQuery.isLoading ? (
        <LoadingState message="Loading repositories..." />
      ) : !reposQuery.data || reposQuery.data.items.length === 0 ? (
        <EmptyState
          icon={<FolderGit2 className="h-5 w-5" aria-hidden="true" />}
          title="No repositories registered"
          description="Upload a ZIP source archive or import a public HTTPS Git repository to begin security auditing."
          action={
            <Button onClick={() => setIntakeOpen(true)}>Add Repository</Button>
          }
        />
      ) : (
        <Card>
          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border-subtle bg-bg-elevated/50 text-xs uppercase tracking-wider text-text-muted">
                  <tr>
                    <th className="px-4 py-3 font-medium">Repository</th>
                    <th className="px-4 py-3 font-medium">Source</th>
                    <th className="px-4 py-3 font-medium">Language</th>
                    <th className="px-4 py-3 font-medium">Files & Tests</th>
                    <th className="px-4 py-3 font-medium">Added</th>
                    <th className="px-4 py-3 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle">
                  {reposQuery.data.items.map((repo) => (
                    <tr
                      key={repo.id}
                      className="hover:bg-bg-elevated/40 transition-colors"
                    >
                      <td className="px-4 py-3">
                        <Link
                          to={`/repositories/${repo.id}`}
                          className="font-medium text-text-primary hover:text-brand-primary transition-colors"
                        >
                          {repo.name}
                        </Link>
                        {repo.default_branch && (
                          <span className="ml-2 font-mono text-xs text-text-muted">
                            ({repo.default_branch})
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <Badge tone="neutral">
                          {repo.source_type === 'zip_upload' ? 'ZIP Upload' : 'HTTPS Git'}
                        </Badge>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-text-secondary">
                        {repo.primary_language ?? 'Unknown'}
                      </td>
                      <td className="px-4 py-3 text-xs text-text-secondary">
                        <span>{repo.total_files} files</span>
                        <span className="mx-1.5 text-text-muted">•</span>
                        <span>
                          {repo.has_tests
                            ? repo.test_frameworks.join(', ') || 'Tests detected'
                            : 'No test suite detected'}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-xs text-text-secondary">
                        {formatDateTime(repo.created_at)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          <Link
                            to={`/repositories/${repo.id}`}
                            className="text-xs font-medium text-brand-primary hover:underline"
                          >
                            Open
                          </Link>
                          <button
                            type="button"
                            aria-label={`Delete repository ${repo.name}`}
                            onClick={() => setDeleteTarget(repo)}
                            className="rounded p-1 text-text-muted hover:bg-red-500/15 hover:text-red-300 cursor-pointer"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      )}

      <RepositoryIntakeModal
        open={intakeOpen}
        onClose={() => setIntakeOpen(false)}
        onSuccess={(repo) => {
          setIntakeOpen(false);
          navigate(`/repositories/${repo.id}`);
        }}
      />

      <Modal
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        title="Delete Repository"
        description="This permanently deletes the repository record along with its associated scans, findings, patches, and reports."
        footer={
          <>
            <Button
              variant="ghost"
              onClick={() => setDeleteTarget(null)}
              disabled={deleteMutation.isPending}
            >
              Cancel
            </Button>
            <Button
              variant="danger"
              isLoading={deleteMutation.isPending}
              onClick={() => {
                if (deleteTarget) deleteMutation.mutate(deleteTarget.id);
              }}
            >
              Confirm Delete
            </Button>
          </>
        }
      >
        {deleteMutation.error && (
          <div className="mb-3">
            <ErrorAlert error={deleteMutation.error} title="Delete failed" />
          </div>
        )}
        <p className="text-sm text-text-secondary">
          Are you sure you want to delete{' '}
          <span className="font-semibold text-text-primary">
            {deleteTarget?.name}
          </span>
          ?
        </p>
      </Modal>
    </section>
  );
}