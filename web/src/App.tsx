import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { Toaster } from 'react-hot-toast';
import { applyTheme, getTheme, getToken } from './lib/api';
import Layout from './components/Layout';
import Login from './pages/Login';
import Dashboard from './pages/Dashboard';
import Apps from './pages/Apps';
import Payloads from './pages/Payloads';
import Cards from './pages/Cards';
import Activations from './pages/Activations';
import Blacklist from './pages/Blacklist';
import Logs from './pages/Logs';
import ApiDocs from './pages/ApiDocs';
import Settings from './pages/Settings';

applyTheme(getTheme());

function RequireAuth({ children }: { children: React.ReactNode }) {
  if (!getToken()) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
}

export default function App() {
  return (
    <BrowserRouter>
      <Toaster position="top-right" />
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route
          path="/"
          element={
            <RequireAuth>
              <Layout />
            </RequireAuth>
          }
        >
          <Route index element={<Dashboard />} />
          <Route path="apps" element={<Apps />} />
          <Route path="payloads" element={<Payloads />} />
          <Route path="cards" element={<Cards />} />
          <Route path="activations" element={<Activations />} />
          <Route path="blacklist" element={<Blacklist />} />
          <Route path="logs" element={<Logs />} />
          <Route path="docs" element={<ApiDocs />} />
          <Route path="settings" element={<Settings />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
}
