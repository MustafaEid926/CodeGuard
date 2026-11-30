import { useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import { Button } from '@/components/ui';
import { cn } from '@/utils/cn';

export function UnifiedDiffViewer({
  diff,
  filePath,
  allowDownload = true,
}: {
  diff: string;
  filePath: string;
  allowDownload?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  const lines = diff.replace(/\r\n/g, '\n').split('\n');

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(diff);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API unavailable in restricted contexts.
    }
  };

  const handleDownload = () => {
    const safeName = filePath.replace(/[^A-Za-z0-9._-]/g, '_');
    const blob = new Blob([diff], { type: 'text/x-diff;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `${safeName}.patch`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="overflow-hidden rounded-lg border border-border-strong bg-bg-canvas">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-subtle bg-bg-elevated/70 px-4 py-2.5">
        <span className="font-mono text-xs font-medium text-text-primary break-all">
          {filePath}
        </span>
        <div className="flex items-center gap-2">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => void handleCopy()}
            leftIcon={
              copied ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              ) : (
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              )
            }
          >
            {copied ? 'Copied' : 'Copy Diff'}
          </Button>
          {allowDownload && (
            <Button
              variant="secondary"
              size="sm"
              onClick={handleDownload}
              leftIcon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Export .patch
            </Button>
          )}
        </div>
      </div>

      <div
        role="region"
        aria-label={`Unified diff for ${filePath}`}
        className="overflow-x-auto"
      >
        <pre className="min-w-full py-2 font-mono text-xs leading-6">
          {lines.map((line, index) => {
            const isFileHeader = line.startsWith('--- ') || line.startsWith('+++ ');
            const isHunkHeader = line.startsWith('@@');
            const isAddition = !isFileHeader && line.startsWith('+');
            const isDeletion = !isFileHeader && line.startsWith('-');

            return (
              <div
                key={index}
                className={cn(
                  'flex px-4 whitespace-pre',
                  isAddition && 'bg-emerald-500/15 text-emerald-200',
                  isDeletion && 'bg-red-500/15 text-red-200',
                  isHunkHeader && 'bg-blue-500/15 text-blue-300 font-semibold',
                  isFileHeader && 'bg-bg-elevated/60 text-text-secondary font-medium',
                  !isAddition &&
                    !isDeletion &&
                    !isHunkHeader &&
                    !isFileHeader &&
                    'text-slate-300',
                )}
              >
                <span
                  aria-hidden="true"
                  className="mr-4 w-8 shrink-0 select-none text-right text-text-muted/70"
                >
                  {index + 1}
                </span>
                <span className="flex-1">{line || ' '}</span>
              </div>
            );
          })}
        </pre>
      </div>
    </div>
  );
}