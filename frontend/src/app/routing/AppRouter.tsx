import { Navigate, Route, Routes } from 'react-router-dom';
import { AppShell } from '@/components/layout';
import { DashboardPage } from '@/features/dashboard/DashboardPage';
import { RepositoriesPage } from '@/features/repositories/RepositoriesPage';
import { RepositoryDetailPage } from '@/features/repositories/RepositoryDetailPage';
import { ScansPage } from '@/features/scans/ScansPage';
import { ScanDetailPage } from '@/features/scans/ScanDetailPage';
import { FindingsPage } from '@/features/findings/FindingsPage';
import { FindingDetailPage } from '@/features/findings/FindingDetailPage';
import { PatchesPage } from '@/features/patches/PatchesPage';
import { PatchDetailPage } from '@/features/patches/PatchDetailPage';
import { ReportsPage } from '@/features/reports/ReportsPage';
import { ReportDetailPage } from '@/features/reports/ReportDetailPage';
import { SettingsPage } from '@/features/settings/SettingsPage';

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route index element={<DashboardPage />} />
        <Route path="repositories" element={<RepositoriesPage />} />
        <Route path="repositories/:repositoryId" element={<RepositoryDetailPage />} />
        <Route path="scans" element={<ScansPage />} />
        <Route path="scans/:scanId" element={<ScanDetailPage />} />
        <Route path="findings" element={<FindingsPage />} />
        <Route path="findings/:findingId" element={<FindingDetailPage />} />
        <Route path="patches" element={<PatchesPage />} />
        <Route path="patches/:patchId" element={<PatchDetailPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="reports/:scanId" element={<ReportDetailPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}