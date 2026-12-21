import React, { useState } from "react";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";

interface SetupResponse {
  secret: string;
  provisioning_uri: string;
}

export function MfaEnrollment() {
  const { user, completeMfaEnrollment, logout } = useAuth();
  const [setup, setSetup] = useState<SetupResponse | null>(null);
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const start = async () => {
    setError("");
    setBusy(true);
    try {
      setSetup(await api<SetupResponse>("/auth/mfa/setup", { method: "POST" }));
    } catch (err: any) {
      setError(err.message ?? "Could not start MFA setup.");
    } finally {
      setBusy(false);
    }
  };

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      await completeMfaEnrollment(code);
    } catch (err: any) {
      setError(err.message ?? "Could not enable MFA.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login-wrap">
      <div className="login-card">
        <div className="login-brand">
          <div className="brand-mark">DB</div>
          <div>
            <strong>DEFAULT BANK</strong>
            <div className="muted small">Security Operations Console</div>
          </div>
        </div>
        <h1>Set up multi-factor authentication</h1>
        <p className="muted small">
          Your role ({user?.role}) requires MFA before you can use the console. Add the secret
          below to an authenticator app, then enter the 6-digit code.
        </p>
        {!setup ? (
          <>
            {error && <div className="error-box">{error}</div>}
            <button className="btn btn-primary" type="button" disabled={busy} onClick={start}>
              {busy ? "Starting…" : "Start MFA setup"}
            </button>
          </>
        ) : (
          <form onSubmit={submit}>
            <p className="small">
              Account: <strong>{user?.email}</strong>
            </p>
            <label className="field">
              Secret key (add this to your authenticator app)
              <input readOnly value={setup.secret} className="mono" onFocus={(e) => e.target.select()} />
            </label>
            <label className="field">
              Provisioning URI
              <input readOnly value={setup.provisioning_uri} className="mono small" onFocus={(e) => e.target.select()} />
            </label>
            <label className="field">
              6-digit code
              <input
                inputMode="numeric"
                maxLength={6}
                value={code}
                autoComplete="one-time-code"
                onChange={(e) => setCode(e.target.value.replace(/[^0-9]/g, ""))}
                placeholder="123456"
                required
              />
            </label>
            {error && <div className="error-box">{error}</div>}
            <button className="btn btn-primary" type="submit" disabled={busy || code.length !== 6}>
              {busy ? "Enabling…" : "Enable MFA and continue"}
            </button>
          </form>
        )}
        <p className="login-foot">
          <button className="btn btn-ghost btn-sm" type="button" onClick={() => logout()}>
            Sign out
          </button>
        </p>
      </div>
    </div>
  );
}
