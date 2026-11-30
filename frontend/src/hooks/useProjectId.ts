import { useCallback, useState } from 'react';
import { ENV } from '@/app/config/env';

const STORAGE_KEY = 'codeguard.active_project_id';

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isValidUuid(value: string): boolean {
  return UUID_REGEX.test(value.trim());
}

export function useProjectId() {
  const [projectId, setProjectIdState] = useState<string>(() => {
    try {
      const stored = window.localStorage.getItem(STORAGE_KEY);
      if (stored && stored.trim()) return stored.trim();
    } catch {
      // Ignore storage access failures in restricted contexts.
    }
    return ENV.DEFAULT_PROJECT_ID;
  });

  const setProjectId = useCallback((nextId: string) => {
    const cleaned = nextId.trim();
    setProjectIdState(cleaned);
    try {
      if (cleaned) {
        window.localStorage.setItem(STORAGE_KEY, cleaned);
      } else {
        window.localStorage.removeItem(STORAGE_KEY);
      }
    } catch {
      // Ignore storage write errors.
    }
  }, []);

  return { projectId, setProjectId };
}
