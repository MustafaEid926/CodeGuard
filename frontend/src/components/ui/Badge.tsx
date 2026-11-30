import type { ReactNode } from 'react';
import { cn } from '@/utils/cn';

export type BadgeTone = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'verified' | 'running' | 'neutral';

const TONE_CLASSES: Record<BadgeTone, string> = {
  critical: 'bg-red-500/15 text-red-300 border-red-500/35',
  high: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
  medium: 'bg-yellow-500/15 text-yellow-200 border-yellow-500/35',
  low: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
  info: 'bg-slate-500/15 text-slate-300 border-slate-500/35',
  verified: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
  running: 'bg-blue-500/15 text-blue-300 border-blue-500/35',
  neutral: 'bg-bg-subtle text-text-secondary border-border-strong',
};

export interface BadgeProps {
  tone?: BadgeTone;
  children: ReactNode;
  className?: string;
}

export function Badge({ tone = 'neutral', children, className }: BadgeProps) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium tracking-wide',
        TONE_CLASSES[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const normalized = severity.toUpperCase();
  const toneMap: Record<string, BadgeTone> = {
    CRITICAL: 'critical',
    HIGH: 'high',
    MEDIUM: 'medium',
    LOW: 'low',
    INFO: 'info',
  };
  return (
    <Badge tone={toneMap[normalized] ?? 'info'}>
      <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden="true" />
      {normalized}
    </Badge>
  );
}

export function ScanStatusBadge({ status }: { status: string }) {
  const normalized = status.toLowerCase();
  const config: Record<string, { label: string; tone: BadgeTone; pulse?: boolean }> = {
    pending: { label: 'Queued', tone: 'medium' },
    running: { label: 'Running', tone: 'running', pulse: true },
    completed: { label: 'Completed', tone: 'verified' },
    failed: { label: 'Failed', tone: 'critical' },
    cancelled: { label: 'Cancelled', tone: 'neutral' },
  };
  const item = config[normalized] ?? { label: status, tone: 'neutral' as BadgeTone };
  return (
    <Badge tone={item.tone}>
      <span
        className={cn(
          'h-1.5 w-1.5 rounded-full bg-current',
          item.pulse && 'animate-pulse',
        )}
        aria-hidden="true"
      />
      {item.label}
    </Badge>
  );
}

export function ValidationStatusBadge({ status }: { status: string | null | undefined }) {
  if (!status) {
    return <Badge tone="neutral">Pending Validation</Badge>;
  }
  const config: Record<string, { label: string; tone: BadgeTone }> = {
    Verified: { label: 'Verified', tone: 'verified' },
    Failed: { label: 'Validation Failed', tone: 'critical' },
    Unverified: { label: 'Unverified', tone: 'medium' },
    NoActionableFindings: { label: 'No Actionable Findings', tone: 'info' },
  };
  const item = config[status] ?? { label: status, tone: 'neutral' as BadgeTone };
  return <Badge tone={item.tone}>{item.label}</Badge>;
}

export function ReviewStatusBadge({ status }: { status: string }) {
  const config: Record<string, { label: string; tone: BadgeTone }> = {
    pending_review: { label: 'Pending Review', tone: 'medium' },
    approved: { label: 'Approved', tone: 'verified' },
    rejected: { label: 'Rejected', tone: 'critical' },
  };
  const item = config[status] ?? { label: status, tone: 'neutral' as BadgeTone };
  return <Badge tone={item.tone}>{item.label}</Badge>;
}
