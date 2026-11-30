import { NavLink } from 'react-router-dom';
import {
  FileText,
  FolderGit2,
  GitPullRequestDraft,
  LayoutDashboard,
  ScanSearch,
  Settings,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { cn } from '@/utils/cn';

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/repositories', label: 'Repositories', icon: FolderGit2 },
  { to: '/scans', label: 'Scans', icon: ScanSearch },
  { to: '/findings', label: 'Findings', icon: ShieldAlert },
  { to: '/patches', label: 'Patch Review', icon: GitPullRequestDraft },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
] as const;

export function Sidebar({
  mobileOpen,
  onCloseMobile,
}: {
  mobileOpen: boolean;
  onCloseMobile: () => void;
}) {
  const navContent = (
    <div className="flex h-full flex-col bg-bg-surface border-r border-border-subtle">
      <div className="flex h-15 items-center justify-between border-b border-border-subtle px-5">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-md bg-brand-primary/15 border border-brand-primary/40 text-brand-primary">
            <ShieldCheck className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <span className="block text-sm font-semibold tracking-tight text-text-primary">
              CodeGuard
            </span>
            <span className="block text-[10px] font-medium uppercase tracking-wider text-text-muted">
              Security Platform
            </span>
          </div>
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation menu"
          className="rounded-md p-1 text-text-muted hover:bg-bg-elevated hover:text-text-primary lg:hidden"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <nav aria-label="Primary navigation" className="flex-1 space-y-1 p-3">
        {NAV_ITEMS.map(({ to, label, icon: Icon, ...rest }) => (
          <NavLink
            key={to}
            to={to}
            end={'end' in rest ? rest.end : false}
            onClick={onCloseMobile}
            className={({ isActive }) =>
              cn(
                'flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors',
                isActive
                  ? 'bg-brand-primary/15 text-blue-300 border border-brand-primary/30'
                  : 'text-text-secondary hover:bg-bg-elevated hover:text-text-primary border border-transparent',
              )
            }
          >
            <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{label}</span>
          </NavLink>
        ))}
      </nav>

      <div className="border-t border-border-subtle p-4 text-xs text-text-muted">
        <p className="font-medium text-text-secondary">Human-in-the-Loop Mode</p>
        <p className="mt-0.5 leading-relaxed">
          Patches are validated in isolated Docker sandboxes and require manual review.
        </p>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden w-64 shrink-0 lg:block">{navContent}</aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/60"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-50 w-64 max-w-[80vw]">{navContent}</aside>
        </div>
      )}
    </>
  );
}