import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { ApiError, createApiClient, formatFriendlyApiError } from '../services/apiClient.js';

const AuthContext = createContext(null);

/**
 * AuthProvider restores server-side cookie sessions via GET /api/auth/me without
 * storing session tokens in localStorage/sessionStorage or inspecting HttpOnly cookies.
 */
export function AuthProvider({ children, apiClient: injectedClient = null }) {
  const [user, setUser] = useState(null);
  const [session, setSession] = useState(null);
  const [initializing, setInitializing] = useState(true);
  const [sessionExpiredMessage, setSessionExpiredMessage] = useState('');

  const handleUnauthorizedRef = useRef(null);
  handleUnauthorizedRef.current = () => {
    setUser((prevUser) => {
      if (prevUser) {
        setSessionExpiredMessage('Your session expired or was revoked. Please sign in again.');
      }
      return null;
    });
    setSession(null);
  };

  const apiClient = useMemo(() => {
    if (injectedClient) {
      return injectedClient;
    }
    return createApiClient({
      onUnauthorized: (err) => handleUnauthorizedRef.current?.(err),
    });
  }, [injectedClient]);

  const refreshSession = useCallback(async () => {
    setInitializing(true);
    try {
      const data = await apiClient.getCurrentUser();
      setUser(data?.user ?? null);
      setSession(data?.session ?? null);
      setSessionExpiredMessage('');
      return data?.user ?? null;
    } catch {
      setUser(null);
      setSession(null);
      return null;
    } finally {
      setInitializing(false);
    }
  }, [apiClient]);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const data = await apiClient.getCurrentUser();
        if (active) {
          setUser(data?.user ?? null);
          setSession(data?.session ?? null);
        }
      } catch {
        if (active) {
          setUser(null);
          setSession(null);
        }
      } finally {
        if (active) {
          setInitializing(false);
        }
      }
    })();
    return () => {
      active = false;
    };
  }, [apiClient]);

  const login = useCallback(
    async ({ email, password }) => {
      setSessionExpiredMessage('');
      const data = await apiClient.login({ email, password });
      // Verify the browser retained the HttpOnly session cookie cleanly before transitioning routes
      try {
        const me = await apiClient.getCurrentUser();
        const verifiedUser = me?.user ?? data.user;
        setUser(verifiedUser);
        setSession(me?.session ?? { id: null, expiresAt: data.expiresAt });
        return verifiedUser;
      } catch (err) {
        if (err?.status === 401) {
          setUser(null);
          setSession(null);
          throw new ApiError(
            'Sign-in succeeded, but your browser did not retain the session cookie. Allow cookies for this site or try a standard browser window.',
            { status: 401, code: 'COOKIE_NOT_RETAINED' }
          );
        }
        setUser(data.user);
        setSession({ id: null, expiresAt: data.expiresAt });
        return data.user;
      }
    },
    [apiClient]
  );

  const register = useCallback(
    async ({ fullName, email, password }) => {
      return apiClient.register({ fullName, email, password });
    },
    [apiClient]
  );

  const logout = useCallback(async () => {
    try {
      await apiClient.logout();
    } catch (err) {
      // Clear local session view on 401/expired session; surface non-401 server errors safely.
      if (err?.status !== 401) {
        throw new Error(formatFriendlyApiError(err, 'Unable to sign out cleanly.'));
      }
    } finally {
      setUser(null);
      setSession(null);
      setSessionExpiredMessage('');
    }
  }, [apiClient]);

  const value = useMemo(
    () => ({
      apiClient,
      user,
      session,
      initializing,
      sessionExpiredMessage,
      clearSessionExpiredMessage: () => setSessionExpiredMessage(''),
      login,
      register,
      logout,
      refreshSession,
    }),
    [apiClient, user, session, initializing, sessionExpiredMessage, login, register, logout, refreshSession]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within AuthProvider');
  }
  return ctx;
}
