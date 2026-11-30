import { useQuery } from '@tanstack/react-query';
import { Menu, Server } from 'lucide-react';
import { Badge } from '@/components/ui';
import { healthService } from '@/services';

export function Header({ onOpenMobileNav }: { onOpenMobileNav: () => void }) {
  const { data: health, isError, isLoading } = useQuery({
    queryKey: ['system', 'health'],
    queryFn: ({ signal }) => healthService.getHealth(signal),
    staleTime: 30_000,
    retry: false,
  });

  const badgeTone = isLoading
    ? 'neutral'
    : isError
      ? 'critical'
      : health?.status === 'ok'
        ? 'verified'
        : 'medium';

  const statusText = isLoading
    ? 'Checking API...'
    : isError
      ? 'API Unreachable'
      : health?.status === 'ok'
        ? 'Backend Healthy'
        : 'Backend Degraded';

  return (
    <header className="sticky top-0 z-30 flex h-15 items-center justify-between border-b border-border-subtle bg-bg-surface/90 px-4 backdrop-blur-sm lg:px-6">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileNav}
          aria-label="Open navigation menu"
          className="rounded-md p-2 text-text-secondary hover:bg-bg-elevated hover:text-text-primary lg:hidden"
        >
          <Menu className="h-5 w-5" aria-hidden="true" />
        </button>
        <div className="text-xs text-text-secondary">
          <span className="font-medium text-text-primary">Workspace:</span>{' '}
          <span className="font-mono text-text-secondary">Local Development</span>
        </div>
      </div>

      <div className="flex items-center gap-3">
        <Badge tone={badgeTone}>
          <Server className="h-3 w-3" aria-hidden="true" />
          <span>{statusText}</span>
        </Badge>
      </div>
    </header>
  );
}