import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api } from "../services/api";
import type { ApiUser } from "../types";

interface LoginResponse {
  access_token: string;
  user: ApiUser;
  mfa_enrollment_required?: boolean;
}

interface MfaEnableResponse {
  mfa_enabled: boolean;
  user: ApiUser;
  access_token?: string;
}

interface AuthState {
  user: ApiUser | null;
  loading: boolean;
  mfaEnrollmentRequired: boolean;
  login: (email: string, password: string, totpCode?: string) => Promise<void>;
  completeMfaEnrollment: (code: string) => Promise<void>;
  logout: () => Promise<void>;
  can: (...roles: string[]) => boolean;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<ApiUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [mfaEnrollmentRequired, setMfaEnrollmentRequired] = useState(false);

  useEffect(() => {
    // The browser sends the HttpOnly session cookie automatically.
    api<ApiUser>("/auth/me")
      .then((me) => {
        setUser(me);
        setMfaEnrollmentRequired(Boolean(me.mfa_enrollment_required));
      })
      .catch(() => {
        setUser(null);
        setMfaEnrollmentRequired(false);
      })
      .finally(() => setLoading(false));
  }, []);

  const login = useCallback(async (email: string, password: string, totpCode?: string) => {
    const body: Record<string, string> = { email, password };
    if (totpCode) {
      body.totp_code = totpCode;
    }
    // The server sets the HttpOnly session cookie and the CSRF cookie.
    const response = await api<LoginResponse>("/auth/login", {
      method: "POST",
      body,
    });
    setUser(response.user);
    setMfaEnrollmentRequired(Boolean(response.mfa_enrollment_required));
  }, []);

  const completeMfaEnrollment = useCallback(async (code: string) => {
    const response = await api<MfaEnableResponse>("/auth/mfa/enable", {
      method: "POST",
      body: { code },
    });
    if (response.mfa_enabled) {
      setUser(response.user);
      setMfaEnrollmentRequired(false);
    }
  }, []);

  const logout = useCallback(async () => {
    try {
      await api("/auth/logout", { method: "POST" });
    } catch {
      // The local view is cleared even if the server call fails.
    }
    setUser(null);
    setMfaEnrollmentRequired(false);
  }, []);

  const can = useCallback(
    (...roles: string[]) => user !== null && roles.includes(user.role),
    [user]
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        mfaEnrollmentRequired,
        login,
        completeMfaEnrollment,
        logout,
        can,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthState {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return context;
}
