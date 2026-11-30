import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  ArrowRight,
  FileCheck2,
  FolderGit2,
  ScanSearch,
  Server,
} from 'lucide-react';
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
  ScanStatusBadge,
  ValidationStatusBadge,
} from '@/components/ui';
import {
  healthService,
  reportService,
  repositoryService,
  scanService,
} from '@/services';
import { formatDateTime, formatShortId } from '@/utils/formatters';

export function DashboardPage() {
  const healthQuery = useQuery({
    queryKey: ['system', 'health'],
    queryFn: ({ signal }) => healthService.getHealth(signal),
    retry: false,
  });

  const reposQuery = useQuery({
    queryKey: ['repositories', { limit: 5, offset: 0 }],
    queryFn: ({ signal }) => repositoryService.list({ limit: 5, offset: 0 }, signal),
  });

  const scansQuery = useQuery({
    queryKey: ['scans', { limit: 10, offset: 0 }],
    queryFn: ({ signal }) => scanService.list({ limit: 10, offset: 0 }, signal),
  });

  const reportsQuery = useQuery({
    queryKey: ['reports', { limit: 20, offset: 0 }],
    queryFn: ({ signal }) => reportService.list({ limit: 20, offset: 0 }, signal),
  });

  const verifiedReportsCount =
    reportsQuery.data?.items.filter((r) => r.validation_status === 'Verified')
      .length ?? 0;

  const activeScansCount =
    scansQuery.data?.items.filter(
      (s) => s.status === 'pending' || s.status === 'running',
    ).length ?? 0;

  const firstError =
    reposQuery.error ?? scansQuery.error ?? reportsQuery.error ?? null;

  return (
    <section>
      <PageHeader
        title="Security Dashboard"
        subtitle="Snapshot of ingested repositories, multi-agent scan runs, and verified remediation outcomes."
        actions={
          <>
            <Link to="/repositories">
              <Button variant="primary" leftIcon={<FolderGit2 className="h-4 w-4" aria-hidden="true" />}>
                Add Repository
              </Button>
            </Link>
            <Link to="/scans">
              <Button variant="secondary" leftIcon={<ScanSearch className="h-4 w-4" aria-hidden="true" />}>
                View All Scans
              </Button>
            </Link>
          </>
        }
      />

      {firstError && (
        <div className="mb-6">
          <ErrorAlert
            error={firstError}
            title="Some dashboard metrics could not be loaded"
            onRetry={() => {
              void reposQuery.refetch();
              void scansQuery.refetch();
              void reportsQuery.refetch();
            }}
          />
        </div>
      )}

      {/* Summary Metric Cards */}
      <div className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Ingested Repositories"
          value={reposQuery.data ? String(reposQuery.data.total) : '—'}
          helper="Stored immutably on disk"
          icon={<FolderGit2 className="h-4 w-4 text-blue-400" aria-hidden="true" />}
          to="/repositories"
        />
        <MetricCard
          label="Total Security Scans"
          value={scansQuery.data ? String(scansQuery.data.total) : '—'}
          helper={`${activeScansCount} currently active in recent page`}
          icon={<ScanSearch className="h-4 w-4 text-sky-400" aria-hidden="true" />}
          to="/scans"
        />
        <MetricCard
          label="Generated Reports"
          value={reportsQuery.data ? String(reportsQuery.data.total) : '—'}
          helper="Evidence-backed audit records"
          icon={<FileCheck2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />}
          to="/reports"
        />
        <MetricCard
          label="Verified Remediations"
          value={reportsQuery.data ? String(verifiedReportsCount) : '—'}
          helper="Passed sandbox regression & security tests"
          icon={<Activity className="h-4 w-4 text-emerald-400" aria-hidden="true" />}
          to="/patches"
        />
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        {/* Recent Scans Table */}
        <Card className="lg:col-span-2">
          <CardHeader
            title="Recent Security Scans"
            description="Latest scan runs fetched from the backend API."
            actions={
              <Link
                to="/scans"
                className="inline-flex items-center gap-1 text-xs font-medium text-brand-primary hover:underline"
              >
                All scans
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
            }
          />
          <CardContent className="p-0">
            {scansQuery.isLoading ? (
              <div className="p-5">
                <LoadingState message="Loading recent scans..." />
              </div>
            ) : !scansQuery.data || scansQuery.data.items.length === 0 ? (
              <div className="p-5">
                <EmptyState
                  title="No scans executed yet"
                  description="Upload a ZIP archive or import an HTTPS Git repository, then trigger your first multi-agent scan."
                  action={
                    <Link to="/repositories">
                      <Button size="sm">Go to Repositories</Button>
                    </Link>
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
                      <th className="px-4 py-3 font-medium">Created</th>
                      <th className="px-4 py-3 text-right font-medium">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle">
                    {scansQuery.data.items.map((scan) => (
                      <tr
                        key={scan.id}
                        className="hover:bg-bg-elevated/40 transition-colors"
                      >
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
            )}
          </CardContent>
        </Card>

        {/* Backend Infrastructure Readiness */}
        <Card>
          <CardHeader
            title="System Readiness"
            description="Live probe of PostgreSQL, Qdrant RAG, and Docker Sandbox."
          />
          <CardContent className="space-y-3">
            {healthQuery.isLoading ? (
              <LoadingState message="Checking backend dependencies..." />
            ) : healthQuery.isError ? (
              <ErrorAlert
                error={healthQuery.error}
                title="Backend health unreachable"
                onRetry={() => void healthQuery.refetch()}
              />
            ) : (
              <>
                <div className="flex items-center justify-between rounded-md border border-border-subtle bg-bg-elevated/60 px-3 py-2.5 text-xs">
                  <span className="font-medium text-text-secondary">Environment</span>
                  <span className="font-mono text-text-primary">
                    {healthQuery.data?.environment ?? 'unknown'}
                  </span>
                </div>
                {Object.entries(healthQuery.data?.dependencies ?? {}).map(
                  ([name, dep]) => (
                    <div
                      key={name}
                      className="rounded-md border border-border-subtle bg-bg-elevated/40 px-3 py-2.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-2 text-xs font-medium capitalize text-text-primary">
                          <Server className="h-3.5 w-3.5 text-text-muted" aria-hidden="true" />
                          {name.replace('_', ' ')}
                        </span>
                        <Badge
                          tone={
                            dep.status === 'healthy'
                              ? 'verified'
                              : dep.status === 'degraded'
                                ? 'medium'
                                : 'critical'
                          }
                        >
                          {dep.status}
                        </Badge>
                      </div>
                      {dep.detail && (
                        <p className="mt-1 text-[11px] text-text-muted">
                          {dep.detail}
                        </p>
                      )}
                    </div>
                  ),
                )}
              </>
            )}
          </CardContent>
        </Card>
      </div>
    </section>
  );
}

function MetricCard({
  label,
  value,
  helper,
  icon,
  to,
}: {
  label: string;
  value: string;
  helper: string;
  icon: React.ReactNode;
  to: string;
}) {
  return (
    <Link to={to} className="block group">
      <Card className="h-full transition-colors group-hover:border-border-strong">
        <CardContent className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-text-secondary">{label}</span>
            <div className="rounded-md bg-bg-elevated p-1.5">{icon}</div>
          </div>
          <p className="mt-3 text-2xl font-semibold tracking-tight text-text-primary">
            {value}
          </p>
          <p className="mt-1 text-xs text-text-muted">{helper}</p>
        </CardContent>
      </Card>
    </Link>
  );
}