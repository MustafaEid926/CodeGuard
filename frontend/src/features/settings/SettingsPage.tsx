import { useState, type FormEvent } from 'react';
import { CheckCircle2 } from 'lucide-react';
import { ENV } from '@/app/config/env';
import { PageHeader } from '@/components/layout';
import { Button, Card, CardContent, CardHeader, ErrorAlert } from '@/components/ui';
import { isValidUuid, useProjectId } from '@/hooks/useProjectId';

export function SettingsPage() {
  const { projectId, setProjectId } = useProjectId();
  const [inputValue, setInputValue] = useState(projectId);
  const [error, setError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState(false);

  const handleSave = (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setSavedNotice(false);

    const trimmed = inputValue.trim();
    if (trimmed && !isValidUuid(trimmed)) {
      setError('Project ID must be a valid UUID (or leave blank to clear).');
      return;
    }

    setProjectId(trimmed);
    setSavedNotice(true);
  };

  return (
    <section className="max-w-2xl">
      <PageHeader
        title="Workspace Settings"
        subtitle="Configure client-side defaults used when ingesting repositories against the CodeGuard API."
      />

      <div className="space-y-6">
        <Card>
          <CardHeader
            title="Default Project Context"
            description="Stored locally in your browser to pre-fill Project ID during ZIP uploads and Git imports."
          />
          <CardContent>
            <form onSubmit={handleSave} className="space-y-4">
              {error && <ErrorAlert error={new Error(error)} title="Invalid UUID" />}

              {savedNotice && (
                <div
                  role="status"
                  className="flex items-center gap-2 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200"
                >
                  <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                  Default Project ID saved locally.
                </div>
              )}

              <div>
                <label
                  htmlFor="settings-project-id"
                  className="block text-xs font-medium text-text-secondary"
                >
                  Default Project UUID
                </label>
                <input
                  id="settings-project-id"
                  type="text"
                  value={inputValue}
                  onChange={(e) => setInputValue(e.target.value)}
                  placeholder="00000000-0000-0000-0000-000000000000"
                  className="mt-1 w-full rounded-md border border-border-strong bg-bg-canvas px-3 py-2 font-mono text-xs text-text-primary placeholder:text-text-muted"
                />
              </div>

              <Button type="submit">Save Default Project ID</Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader
            title="API Connection Details"
            description="Read-only frontend runtime endpoints configured via Vite environment."
          />
          <CardContent className="space-y-2 text-xs">
            <div className="flex items-center justify-between py-1">
              <span className="text-text-muted">API v1 Base URL</span>
              <span className="font-mono text-text-primary">{ENV.API_BASE_URL}</span>
            </div>
            <div className="flex items-center justify-between py-1">
              <span className="text-text-muted">Health Probe URL</span>
              <span className="font-mono text-text-primary">{ENV.HEALTH_URL}</span>
            </div>
            <div className="flex items-center justify-between py-1">
              <span className="text-text-muted">Active Scan Polling Interval</span>
              <span className="font-mono text-text-primary">
                {ENV.SCAN_POLL_INTERVAL_MS} ms
              </span>
            </div>
          </CardContent>
        </Card>
      </div>
    </section>
  );
}