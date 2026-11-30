import type { ReactNode } from 'react';
import { AlertTriangle, Inbox, Loader2 } from 'lucide-react';
import { ApiClientError } from '@/services';
import { Button } from './Button';

export function LoadingState({ message = 'Loading security data...' }: { message?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex flex-col items-center justify-center gap-3 rounded-lg border border-border-subtle bg-bg-surface py-12 text-center"
    >
      <Loader2 className="h-6 w-6 animate-spin text-brand-primary" aria-hidden="true" />
      <p className="text-sm text-text-secondary">{message}</p>
    </div>
  );
}

export function ErrorAlert({
  error,
  title = 'Request failed',
  onRetry,
}: {
  error: unknown;
  title?: string;
  onRetry?: () => void;
}) {
  const message =
    error instanceof ApiClientError
      ? error.message
      : error instanceof Error
        ? error.message
        : 'An unexpected error occurred while communicating with the backend.';
  const requestId = error instanceof ApiClientError ? error.requestId : null;

  return (
    <div
      role="alert"
      className="flex flex-wrap items-start justify-between gap-4 rounded-lg border border-red-500/35 bg-red-500/10 p-4 text-sm"
    >
      <div className="flex items-start gap-3">
        <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-red-400" aria-hidden="true" />
        <div>
          <p className="font-semibold text-red-200">{title}</p>
          <p className="mt-1 text-red-200/90">{message}</p>
          {requestId && (
            <p className="mt-1 font-mono text-xs text-red-300/75">
              Request ID: {requestId}
            </p>
          )}
        </div>
      </div>
      {onRetry && (
        <Button variant="secondary" size="sm" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
  icon,
}: {
  title: string;
  description: string;
  action?: ReactNode;
  icon?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border-strong bg-bg-surface/60 px-6 py-12 text-center">
      <div className="mb-3 rounded-full bg-bg-elevated p-3 text-text-muted">
        {icon ?? <Inbox className="h-5 w-5" aria-hidden="true" />}
      </div>
      <h3 className="text-sm font-semibold text-text-primary">{title}</h3>
      <p className="mt-1 max-w-md text-xs text-text-secondary">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}