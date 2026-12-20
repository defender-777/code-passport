"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import {
  ApiError,
  clearAccessToken,
  getCurrentUser,
  loginAccount,
  probeReviewerAccess,
  registerAccount,
  setAccessToken,
  subscribeToSessionExpiry,
  type ApiUser,
  type UserRole,
} from "@/lib/api";

interface AuthSession {
  readonly id: string;
  readonly user: ApiUser | null;
  readonly role: UserRole | null;
  readonly expiresAt: number;
}

interface AuthContextValue {
  readonly session: AuthSession | null;
  readonly isAuthenticated: boolean;
  authenticate(email: string, password: string, knownUser?: ApiUser): Promise<void>;
  register(email: string, username: string, password: string): Promise<void>;
  signOut(): void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function createSessionId(): string {
  return globalThis.crypto?.randomUUID?.() ?? `${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

export function AuthProvider({ children }: { readonly children: ReactNode }) {
  const [session, setSession] = useState<AuthSession | null>(null);

  const signOut = useCallback(() => {
    clearAccessToken();
    setSession(null);
  }, []);

  const authenticate = useCallback(async (email: string, password: string, knownUser?: ApiUser) => {
    const tokenResponse = await loginAccount({ email, password });
    setAccessToken(tokenResponse.access_token, tokenResponse.expires_in);
    const sessionId = createSessionId();
    const expiresAt = Date.now() + tokenResponse.expires_in * 1000;
    setSession({ id: sessionId, user: knownUser ?? null, role: knownUser?.role ?? null, expiresAt });

    try {
      const profile = await getCurrentUser();
      setSession((current) => current?.id === sessionId ? { ...current, user: profile, role: profile.role } : current);
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) throw cause;
      if (!knownUser) {
        try {
          const hasReviewerAccess = await probeReviewerAccess();
          if (hasReviewerAccess) setSession((current) => current?.id === sessionId ? { ...current, role: "reviewer" } : current);
        } catch (probeError) {
          if (probeError instanceof ApiError && probeError.status === 401) throw probeError;
        }
      }
    }
  }, []);

  const register = useCallback(async (email: string, username: string, password: string) => {
    const user = await registerAccount({ email, username, password });
    await authenticate(email, password, user);
  }, [authenticate]);

  useEffect(() => subscribeToSessionExpiry(() => setSession(null)), []);
  useEffect(() => {
    if (!session) return;
    const timeout = window.setTimeout(signOut, Math.max(0, session.expiresAt - Date.now()));
    return () => window.clearTimeout(timeout);
  }, [session, signOut]);

  const value = useMemo<AuthContextValue>(() => ({
    session,
    isAuthenticated: session !== null,
    authenticate,
    register,
    signOut,
  }), [session, authenticate, register, signOut]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used within AuthProvider");
  return context;
}
