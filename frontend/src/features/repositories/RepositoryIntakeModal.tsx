import { useState, type FormEvent } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { GitBranch, Upload } from 'lucide-react';
import { Button, ErrorAlert, Modal } from '@/components/ui';
import { isValidUuid, useProjectId } from '@/hooks/useProjectId';
import { repositoryService } from '@/services';
import type { RepositoryDetail } from '@/types';
import { cn } from '@/utils/cn';

type IntakeMode = 'zip' | 'git';

export function RepositoryIntakeModal({
  open,
  onClose,
  onSuccess,
}: {
  open: boolean;
  onClose: () => void;
  onSuccess: (repo: RepositoryDetail) => void;
}) {
  const queryClient = useQueryClient();
  const { projectId: savedProjectId, setProjectId: saveProjectId } = useProjectId();

  const [mode, setMode] = useState<IntakeMode>('zip');
  const [projectId, setProjectId] = useState<string>(savedProjectId);
  const [name, setName] = useState<string>('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [sourceUrl, setSourceUrl] = useState<string>('');
  const [branch, setBranch] = useState<string>('');
  const [validationError, setValidationError] = useState<string | null>(null);

  const zipMutation = useMutation({
    mutationFn: repositoryService.uploadZip,
    onSuccess: (repo) => {
      saveProjectId(projectId);
      void queryClient.invalidateQueries({ queryKey: ['repositories'] });
      onSuccess(repo);
    },
  });

  const gitMutation = useMutation({
    mutationFn: repositoryService.importGit,
    onSuccess: (repo) => {
      saveProjectId(projectId);
      void queryClient.invalidateQueries({ queryKey: ['repositories'] });
      onSuccess(repo);
    },
  });

  const isSubmitting = zipMutation.isPending || gitMutation.isPending;
  const apiError = mode === 'zip' ? zipMutation.error : gitMutation.error;

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault();
    setValidationError(null);

    if (!isValidUuid(projectId)) {
      setValidationError(
        'Enter a valid Project UUID (you can also save a default Project ID in Settings).',
      );
      return;
    }

    if (mode === 'zip') {
      if (!selectedFile) {
        setValidationError('Select a .zip archive file to upload.');
        return;
      }
      if (!selectedFile.name.toLowerCase().endsWith('.zip')) {
        setValidationError('Only .zip archive files are supported.');
        return;
      }
      zipMutation.mutate({
        project_id: projectId.trim(),
        name: name.trim() || undefined,
        file: selectedFile,
      });
      return;
    }

    const cleanedUrl = sourceUrl.trim();
    if (!cleanedUrl.startsWith('https://')) {
      setValidationError(
        'Only public HTTPS Git URLs are permitted (http://, ssh://, and file:// are blocked).',
      );
      return;
    }

    gitMutation.mutate({
      project_id: projectId.trim(),
      name: name.trim() || null,
      source_url: cleanedUrl,
      branch: branch.trim() || null,
    });
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Add Target Repository"
      description="Ingest source code into immutable storage for security scanning and sandboxed validation."
    >
      <div
        role="tablist"
        aria-label="Repository intake method"
        className="mb-4 grid grid-cols-2 gap-2 rounded-md bg-bg-canvas p-1 border border-border-subtle"
      >
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'zip'}
          onClick={() => {
            setMode('zip');
            setValidationError(null);
          }}
          className={cn(
            'inline-flex items-center justify-center gap-2 rounded px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer',
            mode === 'zip'
              ? 'bg-bg-elevated text-text-primary border border-border-strong'
              : 'text-text-secondary hover:text-text-primary',
          )}
        >
          <Upload className="h-3.5 w-3.5" aria-hidden="true" />
          ZIP Archive
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'git'}
          onClick={() => {
            setMode('git');
            setValidationError(null);
          }}
          className={cn(
            'inline-flex items-center justify-center gap-2 rounded px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer',
            mode === 'git'
              ? 'bg-bg-elevated text-text-primary border border-border-strong'
              : 'text-text-secondary hover:text-text-primary',
          )}
        >
          <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
          HTTPS Git URL
        </button>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        {validationError && (
          <ErrorAlert
            error={new Error(validationError)}
            title="Input validation required"
          />
        )}
        {apiError && (
          <ErrorAlert error={apiError} title="Repository ingestion rejected" />
        )}

        <div>
          <label
            htmlFor="intake-project-id"
            className="block text-xs font-medium text-text-secondary"
          >
            Project ID (UUID) <span className="text-red-400">*</span>
          </label>
          <input
            id="intake-project-id"
            type="text"
            value={projectId}
            onChange={(e) => setProjectId(e.target.value)}
            placeholder="00000000-0000-0000-0000-000000000000"
            className="mt-1 w-full rounded-md border border-border-strong bg-bg-canvas px-3 py-2 font-mono text-xs text-text-primary placeholder:text-text-muted"
            required
          />
        </div>

        <div>
          <label
            htmlFor="intake-repo-name"
            className="block text-xs font-medium text-text-secondary"
          >
            Repository Display Name (optional)
          </label>
          <input
            id="intake-repo-name"
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="payments-backend"
            className="mt-1 w-full rounded-md border border-border-strong bg-bg-canvas px-3 py-2 text-sm text-text-primary placeholder:text-text-muted"
          />
        </div>

        {mode === 'zip' ? (
          <div>
            <label
              htmlFor="intake-zip-file"
              className="block text-xs font-medium text-text-secondary"
            >
              Source Archive (.zip) <span className="text-red-400">*</span>
            </label>
            <input
              id="intake-zip-file"
              type="file"
              accept=".zip,application/zip"
              onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
              className="mt-1 block w-full rounded-md border border-border-strong bg-bg-canvas px-3 py-2 text-xs text-text-secondary file:mr-3 file:rounded file:border-0 file:bg-bg-elevated file:px-3 file:py-1 file:text-xs file:font-medium file:text-text-primary hover:file:bg-bg-subtle"
            />
            <p className="mt-1 text-[11px] text-text-muted">
              Protected against Zip-Slip path traversal, symlink escapes, and oversized archives.
            </p>
          </div>
        ) : (
          <>
            <div>
              <label
                htmlFor="intake-git-url"
                className="block text-xs font-medium text-text-secondary"
              >
                HTTPS Repository URL <span className="text-red-400">*</span>
              </label>
              <input
                id="intake-git-url"
                type="url"
                value={sourceUrl}
                onChange={(e) => setSourceUrl(e.target.value)}
                placeholder="https://github.com/owner/repository.git"
                className="mt-1 w-full rounded-md border border-border-strong bg-bg-canvas px-3 py-2 font-mono text-xs text-text-primary placeholder:text-text-muted"
                required
              />
            </div>
            <div>
              <label
                htmlFor="intake-git-branch"
                className="block text-xs font-medium text-text-secondary"
              >
                Branch (optional)
              </label>
              <input
                id="intake-git-branch"
                type="text"
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
                placeholder="main"
                className="mt-1 w-full rounded-md border border-border-strong bg-bg-canvas px-3 py-2 font-mono text-xs text-text-primary placeholder:text-text-muted"
              />
            </div>
          </>
        )}

        <div className="flex items-center justify-end gap-2 pt-2">
          <Button variant="ghost" onClick={onClose} disabled={isSubmitting}>
            Cancel
          </Button>
          <Button type="submit" isLoading={isSubmitting}>
            {mode === 'zip' ? 'Upload & Inspect' : 'Clone & Inspect'}
          </Button>
        </div>
      </form>
    </Modal>
  );
}