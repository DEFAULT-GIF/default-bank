import React, { useState } from "react";
import { useAuth } from "../hooks/useAuth";

export function Login() {
  const { login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await login(email, password, totp || undefined);
    } catch (err: any) {
      setError(err.message ?? "Login failed.");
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
        <h1>Sign in</h1>
        <p className="muted small">
          Access is role-based. All sign-in attempts are written to the tamper-evident audit trail.
        </p>
        <form onSubmit={submit}>
          <label className="field">
            Email
            <input
              type="email"
              value={email}
              autoComplete="username"
              onChange={(e) => setEmail(e.target.value)}
              required
            />
          </label>
          <label className="field">
            Password
            <input
              type="password"
              value={password}
              autoComplete="current-password"
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </label>
          <label className="field">
            MFA code (only if MFA is enabled)
            <input
              inputMode="numeric"
              maxLength={6}
              value={totp}
              autoComplete="one-time-code"
              onChange={(e) => setTotp(e.target.value.replace(/[^0-9]/g, ""))}
              placeholder="6-digit code"
            />
          </label>
          {error && <div className="error-box">{error}</div>}
          <button className="btn btn-primary" type="submit" disabled={busy}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </form>
        <p className="login-foot">
          The first administrator is created from the <span className="mono">SEED_ADMIN_*</span>{" "}
          environment variables. Change the default password before any shared use.
        </p>
      </div>
    </div>
  );
}
