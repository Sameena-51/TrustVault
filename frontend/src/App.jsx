import React from 'react';
import { BrowserRouter, Navigate, Outlet, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext.jsx';
import { ToastProvider } from './context/ToastContext.jsx';
import { AppLayout } from './components/layout/AppLayout.jsx';
import { LoadingState } from './components/common/StateFeedback.jsx';
import { LoginPage } from './pages/LoginPage.jsx';
import { SignupPage } from './pages/SignupPage.jsx';
import { DashboardPage } from './pages/DashboardPage.jsx';
import { MyDocumentsPage } from './pages/MyDocumentsPage.jsx';
import { SharedDocumentsPage } from './pages/SharedDocumentsPage.jsx';
import { UploadDocumentPage } from './pages/UploadDocumentPage.jsx';
import { DocumentDetailsPage } from './pages/DocumentDetailsPage.jsx';
import { SharingPage } from './pages/SharingPage.jsx';
import { AuditLogsPage } from './pages/AuditLogsPage.jsx';
import { AccountPage } from './pages/AccountPage.jsx';

function PublicOnlyRoute() {
  const { user, initializing } = useAuth();
  if (initializing) {
    return (
      <div className="tv-auth-shell">
        <div className="tv-auth-card">
          <LoadingState message="Verifying active session..." />
        </div>
      </div>
    );
  }
  if (user) {
    return <Navigate to="/dashboard" replace />;
  }
  return <Outlet />;
}

function RequireSessionRoute() {
  const { user, initializing } = useAuth();
  if (initializing) {
    return (
      <div className="tv-auth-shell">
        <div className="tv-auth-card">
          <LoadingState message="Verifying active session..." />
        </div>
      </div>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return (
    <AppLayout>
      <Outlet />
    </AppLayout>
  );
}

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<PublicOnlyRoute />}>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/signup" element={<SignupPage />} />
      </Route>

      <Route element={<RequireSessionRoute />}>
        <Route path="/dashboard" element={<DashboardPage />} />
        <Route path="/documents/owned" element={<MyDocumentsPage />} />
        <Route path="/documents/shared" element={<SharedDocumentsPage />} />
        <Route path="/documents/upload" element={<UploadDocumentPage />} />
        <Route path="/documents/:documentId" element={<DocumentDetailsPage />} />
        <Route path="/documents/:documentId/sharing" element={<SharingPage />} />
        <Route path="/audit-logs" element={<AuditLogsPage />} />
        <Route path="/settings" element={<AccountPage />} />
      </Route>

      <Route path="/" element={<Navigate to="/dashboard" replace />} />
      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  );
}

export default function App({ apiClient = null }) {
  return (
    <ToastProvider>
      <AuthProvider apiClient={apiClient}>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </AuthProvider>
    </ToastProvider>
  );
}
