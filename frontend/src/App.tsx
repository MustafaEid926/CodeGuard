import { AppProviders } from '@/app/providers/AppProviders';
import { AppRoutes } from '@/app/routing/AppRouter';

export function App() {
  return (
    <AppProviders>
      <AppRoutes />
    </AppProviders>
  );
}

export default App;