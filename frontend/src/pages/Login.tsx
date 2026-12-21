import React, { useState } from "react";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";

type Mode = "login" | "signup" | "org";

export function Login() {
  const { login } = useAuth();
  const [mode, setMode] = useState<Mode>("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [signup, setSignup] = useState({ email: "", full_name: "", password: "" });
  const [org, setOrg] = useState({
    organization_name: "",
    contact_email: "",
    admin_full_name: "",
    admin_email: "",
    admin_password: "",
    notes: "",
  });
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  const switchMode = (next: Mode) => {
    setMode(next);
    setError("");
    setNotice("");
  };

  const submitLogin = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await login(email, password, totp || undefined);
    } catch (err: any) {
      setError(err.message ?? "Login failed.");
    } finally {
      setBusy(false);
    }
  };

  const submitSignup = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const response = await api<{ message: string }>("/auth/register", {
        method: "POST",
        body: signup,
      });
      setNotice(response.message);
      setSignup({ email: "", full_name: "", password: "" });
    } catch (err: any) {
      setError(err.message ?? "Sign-up failed.");
    } finally {
      setBusy(false);
    }
  };

  const submitOrg = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const response = await api<{ message: string }>("/auth/register-organization", {
        method: "POST",
        body: org,
      });
      setNotice(response.message);
      setOrg({
        organization_name: "",
        contact_email: "",
        admin_full_name: "",
        admin_email: "",
        admin_password: "",
        notes: "",
      });
    } catch (err: any) {
      setError(err.message ?? "Application failed.");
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

        <div className="row gap wrap" style={{ marginBottom: 14 }}>
          <button
            type="button"
            className={`btn btn-sm ${mode === "login" ? "btn-primary" : "btn-ghost"}`}
            onClick={() => switchMode("login")}
          >
            Sign in
          </button>
          <button
            type="button"
            className={`btn btn-sm ${mode === "signup" ? "btn-primary" : "btn-ghost"}`}
            onClick={() => switchMode("signup")}
          >
            Create account
          </button>
          <button
            type="button"
            className={`btn btn-sm ${mode === "org" ? "btn-primary" : "btn-ghost"}`}
            onClick={() => switchMode("org")}
          >
            Register bank / office
          </button>
        </div>

        {mode === "login" && (
          <>
            <h1>Sign in</h1>
            <p className="muted small">
              Access is role-based. All sign-in attempts are written to the tamper-evident audit
              trail.
            </p>
            <form onSubmit={submitLogin}>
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
              {notice && <div className="result-box">{notice}</div>}
              <button className="btn btn-primary" type="submit" disabled={busy}>
                {busy ? "Signing in…" : "Sign in"}
              </button>
            </form>
            <p className="login-foot">
              The first administrator is created from the <span className="mono">SEED_ADMIN_*</span>{" "}
              environment variables. Change the default password before any shared use.
            </p>
          </>
        )}

        {mode === "signup" && (
          <>
            <h1>Create account</h1>
            <p className="muted small">
              New accounts start as read-only viewers. A platform administrator must activate the
              account before the first sign-in. Password: 12+ characters with upper, lower and
              digit.
            </p>
            <form onSubmit={submitSignup}>
              <label className="field">
                Email
                <input
                  type="email"
                  value={signup.email}
                  autoComplete="username"
                  onChange={(e) => setSignup({ ...signup, email: e.target.value })}
                  required
                />
              </label>
              <label className="field">
                Full name
                <input
                  value={signup.full_name}
                  autoComplete="name"
                  onChange={(e) => setSignup({ ...signup, full_name: e.target.value })}
                />
              </label>
              <label className="field">
                Password
                <input
                  type="password"
                  value={signup.password}
                  autoComplete="new-password"
                  onChange={(e) => setSignup({ ...signup, password: e.target.value })}
                  required
                />
              </label>
              {error && <div className="error-box">{error}</div>}
              {notice && <div className="result-box">{notice}</div>}
              <button className="btn btn-primary" type="submit" disabled={busy}>
                {busy ? "Creating account…" : "Create account"}
              </button>
            </form>
          </>
        )}

        {mode === "org" && (
          <>
            <h1>Register a bank or office</h1>
            <p className="muted small">
              Banks and offices apply for their own isolated workspace. A platform administrator
              reviews the application. After approval, the organization administrator can sign in
              and add staff accounts. Organization accounts see only their own organization data.
            </p>
            <form onSubmit={submitOrg}>
              <label className="field">
                Organization name
                <input
                  value={org.organization_name}
                  onChange={(e) => setOrg({ ...org, organization_name: e.target.value })}
                  required
                />
              </label>
              <label className="field">
                Office contact email
                <input
                  type="email"
                  value={org.contact_email}
                  onChange={(e) => setOrg({ ...org, contact_email: e.target.value })}
                  required
                />
              </label>
              <label className="field">
                Administrator full name
                <input
                  value={org.admin_full_name}
                  onChange={(e) => setOrg({ ...org, admin_full_name: e.target.value })}
                />
              </label>
              <label className="field">
                Administrator email (this is the sign-in email)
                <input
                  type="email"
                  value={org.admin_email}
                  onChange={(e) => setOrg({ ...org, admin_email: e.target.value })}
                  required
                />
              </label>
              <label className="field">
                Administrator password
                <input
                  type="password"
                  value={org.admin_password}
                  autoComplete="new-password"
                  onChange={(e) => setOrg({ ...org, admin_password: e.target.value })}
                  required
                />
              </label>
              <label className="field">
                Short note (optional)
                <input
                  value={org.notes}
                  onChange={(e) => setOrg({ ...org, notes: e.target.value })}
                />
              </label>
              {error && <div className="error-box">{error}</div>}
              {notice && <div className="result-box">{notice}</div>}
              <button className="btn btn-primary" type="submit" disabled={busy}>
                {busy ? "Sending application…" : "Send application"}
              </button>
            </form>
          </>
        )}
      </div>
    </div>
  );
}
