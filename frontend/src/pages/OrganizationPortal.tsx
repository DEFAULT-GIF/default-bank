import React, { useCallback, useEffect, useState } from "react";
import { Badge, Card, Empty, ErrorBox, EventTable, Spinner, StatCard, formatTime } from "../components/ui";
import { useAuth } from "../hooks/useAuth";
import { api, downloadFile, uploadAppBundle } from "../services/api";
import type { ApiUser, Incident, OrgApp, Organization, SecurityEvent } from "../types";

interface OrgMe {
  organization: Organization;
  stats: {
    total_events: number;
    flagged_events: number;
    open_incidents: number;
    total_incidents: number;
    users: number;
  };
  latest_events: SecurityEvent[];
  latest_incidents: Incident[];
}

type PortalTab = "overview" | "apps";

export function OrganizationPortal() {
  const { user, logout } = useAuth();
  const isAdmin = user?.role === "org_admin";
  const isAnalyst = user?.role === "org_admin" || user?.role === "org_analyst";
  const [summary, setSummary] = useState<OrgMe | null>(null);
  const [error, setError] = useState("");
  const [tick, setTick] = useState(0);
  const [users, setUsers] = useState<ApiUser[]>([]);
  const [usersError, setUsersError] = useState("");
  const [userMessage, setUserMessage] = useState("");
  const [newUser, setNewUser] = useState({ email: "", full_name: "", password: "", role: "org_viewer" });
  const [entity, setEntity] = useState("user:org-demo-1");
  const [eventMessage, setEventMessage] = useState("");
  const [busy, setBusy] = useState(false);

  const [tab, setTab] = useState<PortalTab>("overview");
  const [menuOpen, setMenuOpen] = useState(false);
  const [apps, setApps] = useState<OrgApp[]>([]);
  const [appsError, setAppsError] = useState("");
  const [selectedAppId, setSelectedAppId] = useState<string | null>(null);
  const [launchUrl, setLaunchUrl] = useState("");
  const [appMessage, setAppMessage] = useState("");
  const [appBusy, setAppBusy] = useState(false);
  const [newApp, setNewApp] = useState({ name: "", embed_url: "", description: "" });

  const selectedApp = apps.find((item) => item.id === selectedAppId) ?? null;

  const loadSummary = useCallback(() => {
    setError("");
    api<OrgMe>("/org/me")
      .then(setSummary)
      .catch((err) => setError(err.message));
  }, []);

  const loadUsers = useCallback(() => {
    if (!isAdmin) return;
    setUsersError("");
    api<{ items: ApiUser[] }>("/org/users")
      .then((data) => setUsers(data.items))
      .catch((err) => setUsersError(err.message));
  }, [isAdmin]);

  const loadApps = useCallback(() => {
    setAppsError("");
    api<{ items: OrgApp[] }>("/org/apps")
      .then((data) => setApps(data.items))
      .catch((err) => setAppsError(err.message));
  }, []);

  useEffect(() => {
    loadSummary();
    loadUsers();
    loadApps();
  }, [loadSummary, loadUsers, loadApps, tick]);

  const createUser = async (event: React.FormEvent) => {
    event.preventDefault();
    setUserMessage("");
    setBusy(true);
    try {
      await api("/org/users", { method: "POST", body: newUser });
      setNewUser({ email: "", full_name: "", password: "", role: "org_viewer" });
      setUserMessage("Staff account created.");
      setTick((value) => value + 1);
    } catch (err: any) {
      setUserMessage(err.message ?? "Could not create the user.");
    } finally {
      setBusy(false);
    }
  };

  const updateUser = async (target: ApiUser, changes: Record<string, unknown>) => {
    setUserMessage("");
    try {
      await api(`/org/users/${target.id}`, { method: "PATCH", body: changes });
      setTick((value) => value + 1);
    } catch (err: any) {
      setUserMessage(err.message ?? "Could not update the user.");
    }
  };

  const sendTestEvent = async () => {
    setEventMessage("");
    setBusy(true);
    try {
      const response = await api<{ event: SecurityEvent }>("/org/events/ingest", {
        method: "POST",
        body: {
          source_module: "identity",
          category: "login_failure",
          severity: "low",
          entity_id: entity,
          title: "Organization test event",
          metadata: { reason: "bad_password", organization_test: true },
          is_synthetic: true,
        },
      });
      setEventMessage(`Event recorded. Risk score ${response.event.risk_score}.`);
      setTick((value) => value + 1);
    } catch (err: any) {
      setEventMessage(err.message ?? "Could not record the event.");
    } finally {
      setBusy(false);
    }
  };

  const openApp = async (app: OrgApp) => {
    setAppMessage("");
    setMenuOpen(false);
    try {
      const launched = await api<{ mode: string; url: string }>(`/org/apps/${app.id}/launch`, {
        method: "POST",
      });
      setLaunchUrl(launched.url);
      setSelectedAppId(app.id);
      setTab("apps");
    } catch (err: any) {
      setAppMessage(err.message ?? "Could not launch the app.");
      setSelectedAppId(null);
      setTab("apps");
    }
  };

  const showAppList = () => {
    setSelectedAppId(null);
    setLaunchUrl("");
    setMenuOpen(false);
    setTab("apps");
  };

  const createApp = async (event: React.FormEvent) => {
    event.preventDefault();
    setAppMessage("");
    setAppBusy(true);
    try {
      await api("/org/apps", { method: "POST", body: newApp });
      setNewApp({ name: "", embed_url: "", description: "" });
      setAppMessage("Bank app added.");
      setTick((value) => value + 1);
    } catch (err: any) {
      setAppMessage(err.message ?? "Could not add the app.");
    } finally {
      setAppBusy(false);
    }
  };

  const updateApp = async (target: OrgApp, changes: Record<string, unknown>) => {
    setAppMessage("");
    try {
      await api(`/org/apps/${target.id}`, { method: "PATCH", body: changes });
      setTick((value) => value + 1);
    } catch (err: any) {
      setAppMessage(err.message ?? "Could not update the app.");
    }
  };

  const removeApp = async (target: OrgApp) => {
    if (!window.confirm(`Remove "${target.name}" from the organization portal?`)) return;
    setAppMessage("");
    try {
      await api(`/org/apps/${target.id}`, { method: "DELETE" });
      if (selectedAppId === target.id) {
        setSelectedAppId(null);
        setLaunchUrl("");
      }
      setAppMessage("Bank app removed.");
      setTick((value) => value + 1);
    } catch (err: any) {
      setAppMessage(err.message ?? "Could not remove the app.");
    }
  };

  const uploadBundle = async (target: OrgApp, file: File) => {
    if (!file.name.toLowerCase().endsWith(".zip")) {
      setAppMessage("Choose a .zip file.");
      return;
    }
    setAppMessage("");
    setAppBusy(true);
    try {
      const updated = await uploadAppBundle(target.id, file);
      setAppMessage(
        `App bundle saved: ${updated.bundle_file_count} files, ${updated.bundle_size_bytes} bytes, checksum ${String(
          updated.bundle_sha256,
        ).slice(0, 16)}…`,
      );
      setTick((value) => value + 1);
    } catch (err: any) {
      setAppMessage(err.message ?? "Could not upload the app bundle.");
    } finally {
      setAppBusy(false);
    }
  };

  const downloadBundle = async (target: OrgApp) => {
    setAppMessage("");
    try {
      const filename = `${summary?.organization.slug ?? "bank"}-${target.slug}.zip`;
      await downloadFile(`/org/apps/${target.id}/download`, {}, filename);
    } catch (err: any) {
      setAppMessage(err.message ?? "Could not download the app bundle.");
    }
  };

  const removeBundle = async (target: OrgApp) => {
    if (!window.confirm(`Remove the uploaded bundle from "${target.name}"?`)) return;
    setAppMessage("");
    try {
      await api(`/org/apps/${target.id}/bundle`, { method: "DELETE" });
      setAppMessage("App bundle removed.");
      setTick((value) => value + 1);
    } catch (err: any) {
      setAppMessage(err.message ?? "Could not remove the app bundle.");
    }
  };

  return (
    <div className="shell">
      {menuOpen && <div className="sidebar-backdrop" onClick={() => setMenuOpen(false)} />}
      <aside className={`sidebar ${menuOpen ? "open" : ""}`}>
        <div className="brand">
          <div className="brand-mark">DB</div>
          <div>
            <strong>{summary?.organization.name ?? "Organization"}</strong>
            <span>Organization portal</span>
          </div>
        </div>
        <nav>
          <div className="nav-group">
            <span className="nav-group-label">Workspace</span>
            <button
              type="button"
              className={`nav-link nav-link-btn ${tab === "overview" ? "active" : ""}`}
              onClick={() => {
                setTab("overview");
                setMenuOpen(false);
              }}
            >
              Organization overview
            </button>
            <span className="nav-link">Scoped to your organization only</span>
          </div>
          <div className="nav-group">
            <span className="nav-group-label">Bank apps</span>
            {apps.length === 0 && !isAdmin && (
              <span className="nav-link muted">No apps added yet</span>
            )}
            {apps.map((app) => (
              <button
                key={app.id}
                type="button"
                className={`nav-link nav-link-btn ${
                  tab === "apps" && selectedAppId === app.id ? "active" : ""
                }`}
                onClick={() => openApp(app)}
              >
                {app.name}
                {!app.is_active && isAdmin ? " (disabled)" : ""}
              </button>
            ))}
            {isAdmin && (
              <button
                type="button"
                className={`nav-link nav-link-btn ${
                  tab === "apps" && selectedAppId === null ? "active" : ""
                }`}
                onClick={showAppList}
              >
                Manage apps
              </button>
            )}
          </div>
        </nav>
        <div className="sidebar-foot">
          <span className="small muted">Defensive research build. No live financial systems.</span>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <button
            type="button"
            className="btn btn-ghost btn-sm menu-toggle"
            onClick={() => setMenuOpen((open) => !open)}
          >
            ☰ Menu
          </button>
          <div className="topbar-title">
            <span className="muted small">Organization security portal</span>
          </div>
          <div className="topbar-user">
            <div className="user-meta">
              <strong>{user?.email}</strong>
              <Badge value={user?.role ?? "org_viewer"} />
            </div>
            <button className="btn btn-ghost btn-sm" onClick={() => void logout()}>
              Log out
            </button>
          </div>
        </header>

        <main className="content stack">
          <div className="page-head">
            <div>
              <h1>{summary?.organization.name ?? "Organization portal"}</h1>
              <p>
                This workspace is isolated to your organization. Platform-wide pages and other
                organizations&apos; data are not accessible from these accounts.
              </p>
            </div>
          </div>

          {error && <ErrorBox message={error} onRetry={loadSummary} />}
          {!summary && !error && <Spinner label="Loading organization overview…" />}

          {summary && tab === "overview" && (
            <>
              <div className="grid grid-4">
                <StatCard label="Organization status" value={<Badge value={summary.organization.status} />} />
                <StatCard label="Events" value={summary.stats.total_events} hint={`${summary.stats.flagged_events} flagged at 50+`} />
                <StatCard label="Open incidents" value={summary.stats.open_incidents} hint={`${summary.stats.total_incidents} total`} tone={summary.stats.open_incidents > 0 ? "high" : "neutral"} />
                <StatCard label="Team members" value={summary.stats.users} />
              </div>

              {isAnalyst && (
                <Card
                  title="Submit a test event"
                  subtitle="Synthetic event scoped to your organization. It goes through the same detection and risk pipeline."
                >
                  {eventMessage && <div className="result-box">{eventMessage}</div>}
                  <div className="row gap wrap">
                    <label className="field" style={{ marginBottom: 0 }}>
                      Entity ID
                      <input value={entity} onChange={(e) => setEntity(e.target.value)} />
                    </label>
                    <button className="btn btn-primary" type="button" disabled={busy} onClick={sendTestEvent}>
                      {busy ? "Sending…" : "Send test event"}
                    </button>
                  </div>
                </Card>
              )}

              <Card title="Latest events in your organization" subtitle="Newest first. Only events with your organization ID appear here.">
                <EventTable events={summary.latest_events} />
              </Card>

              <Card title="Latest incidents" subtitle="Incidents opened from your organization's events.">
                {summary.latest_incidents.length === 0 ? (
                  <Empty text="No incidents yet." />
                ) : (
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Number</th>
                          <th>Title</th>
                          <th>Severity</th>
                          <th>Status</th>
                          <th>Entity</th>
                          <th className="num">Risk</th>
                          <th>Created</th>
                        </tr>
                      </thead>
                      <tbody>
                        {summary.latest_incidents.map((incident) => (
                          <tr key={incident.id}>
                            <td className="mono small">{incident.incident_number}</td>
                            <td>{incident.title}</td>
                            <td><Badge value={incident.severity} /></td>
                            <td><Badge value={incident.status} /></td>
                            <td className="mono small">{incident.entity_id}</td>
                            <td className="num">{incident.risk_score.toFixed(1)}</td>
                            <td className="small nowrap">{formatTime(incident.created_at)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Card>

              {isAdmin && (
                <Card title="Organization users" subtitle="Only organization administrators can see this list. Organization roles: org_admin, org_analyst, org_viewer.">
                  {usersError && <ErrorBox message={usersError} onRetry={loadUsers} />}
                  {userMessage && <div className="error-box">{userMessage}</div>}
                  {users.length === 0 && !usersError ? (
                    <Spinner label="Loading users…" />
                  ) : (
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Email</th>
                            <th>Name</th>
                            <th>Role</th>
                            <th>Active</th>
                            <th>MFA</th>
                            <th>Last login</th>
                            <th />
                          </tr>
                        </thead>
                        <tbody>
                          {users.map((item) => (
                            <tr key={item.id}>
                              <td>
                                {item.email}
                                {item.id === user?.id && <span className="muted small"> (you)</span>}
                              </td>
                              <td>{item.full_name || "—"}</td>
                              <td>
                                <select
                                  value={item.role}
                                  disabled={item.id === user?.id}
                                  onChange={(e) => updateUser(item, { role: e.target.value })}
                                  style={{ width: 130 }}
                                >
                                  {["org_admin", "org_analyst", "org_viewer"].map((role) => (
                                    <option key={role} value={role}>
                                      {role}
                                    </option>
                                  ))}
                                </select>
                              </td>
                              <td>
                                <button
                                  className="btn btn-ghost btn-sm"
                                  disabled={item.id === user?.id}
                                  onClick={() => updateUser(item, { is_active: !item.is_active })}
                                >
                                  {item.is_active ? "Disable" : "Enable"}
                                </button>
                              </td>
                              <td>
                                <Badge value={item.mfa_enabled ? "active" : "disabled"} />
                              </td>
                              <td className="small nowrap">{formatTime(item.last_login_at)}</td>
                              <td />
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  <h4>Add staff account</h4>
                  <form className="form-grid" onSubmit={createUser}>
                    <label className="field">
                      Email
                      <input
                        type="email"
                        value={newUser.email}
                        onChange={(e) => setNewUser({ ...newUser, email: e.target.value })}
                        required
                      />
                    </label>
                    <label className="field">
                      Full name
                      <input
                        value={newUser.full_name}
                        onChange={(e) => setNewUser({ ...newUser, full_name: e.target.value })}
                      />
                    </label>
                    <label className="field">
                      Password
                      <input
                        type="password"
                        value={newUser.password}
                        autoComplete="new-password"
                        onChange={(e) => setNewUser({ ...newUser, password: e.target.value })}
                        required
                      />
                    </label>
                    <label className="field">
                      Role
                      <select
                        value={newUser.role}
                        onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}
                      >
                        {["org_viewer", "org_analyst", "org_admin"].map((role) => (
                          <option key={role} value={role}>
                            {role}
                          </option>
                        ))}
                      </select>
                    </label>
                    <button className="btn btn-primary" type="submit" disabled={busy}>
                      Create staff account
                    </button>
                  </form>
                </Card>
              )}
            </>
          )}

          {tab === "apps" && (
            <>
              {selectedApp ? (
                <Card
                  title={selectedApp.name}
                  subtitle={selectedApp.description || "This app is hosted by your organization and opens inside this portal."}
                  actions={
                    <>
                      {selectedApp.has_bundle && isAnalyst && (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => void downloadBundle(selectedApp)}
                        >
                          Download ZIP
                        </button>
                      )}
                      <button type="button" className="btn btn-ghost btn-sm" onClick={showAppList}>
                        Back to apps
                      </button>
                    </>
                  }
                >
                  <p className="small muted">
                    The app runs in a sandboxed frame. It cannot read this console&apos;s sign-in token,
                    local storage or data.
                    {selectedApp.has_bundle
                      ? " It is served by DEFAULT BANK from the uploaded bundle with a short-lived signed launch link."
                      : " It opens from its HTTPS address."}
                  </p>
                  <iframe
                    key={selectedApp.id}
                    title={selectedApp.name}
                    src={launchUrl || selectedApp.embed_url}
                    className="app-frame"
                    sandbox="allow-scripts allow-forms allow-popups allow-downloads"
                    referrerPolicy="no-referrer"
                    loading="lazy"
                  />
                </Card>
              ) : (
                <>
                  <Card
                    title="Bank apps"
                    subtitle="Apps added by your organization. Each app opens inside this portal in a sandboxed frame."
                  >
                    {appsError && <ErrorBox message={appsError} onRetry={loadApps} />}
                    {apps.length === 0 && !appsError ? (
                      <Empty text="No apps have been added yet." />
                    ) : (
                      <div className="table-wrap">
                        <table className="apps-table">
                          <thead>
                            <tr>
                              <th>Name</th>
                              <th>Source</th>
                              <th>Status</th>
                              <th />
                            </tr>
                          </thead>
                          <tbody>
                            {apps.map((app) => (
                              <tr key={app.id}>
                                <td>
                                  <strong>{app.name}</strong>
                                  {app.description && <div className="small muted">{app.description}</div>}
                                </td>
                                <td className="small">
                                  {app.has_bundle ? (
                                    <>
                                      Hosted bundle · {app.bundle_file_count} files
                                      <div className="mono muted">{app.bundle_sha256.slice(0, 16)}…</div>
                                    </>
                                  ) : app.embed_url ? (
                                    <span className="mono">{app.embed_url}</span>
                                  ) : (
                                    <span className="muted">No link or bundle yet</span>
                                  )}
                                </td>
                                <td>
                                  <Badge value={app.is_active ? "active" : "disabled"} />
                                </td>
                                <td>
                                  <button
                                    type="button"
                                    className="btn btn-primary btn-sm"
                                    onClick={() => void openApp(app)}
                                  >
                                    Open
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </Card>

                  {isAdmin && (
                    <Card
                      title="Manage bank apps"
                      subtitle="Only organization administrators can add or change apps. Add an HTTPS link, or upload the entire static app as a ZIP. Up to 20 apps per organization."
                    >
                      {appMessage && <div className="result-box">{appMessage}</div>}
                      <p className="small muted">
                        ZIP rules: static web files only, index.html at the top level, relative asset paths
                        (for example Vite base &apos;./&apos;), max 5 MB, max 300 files. Server code is not accepted.
                        Uploaded apps are stored by DEFAULT BANK, served from a signed short-lived link in a
                        sandboxed frame, and downloaded as a ZIP named after your bank. Downloads are audited.
                      </p>
                      <h4>Add an app</h4>
                      <form className="form-grid" onSubmit={createApp}>
                        <label className="field">
                          App name
                          <input
                            value={newApp.name}
                            maxLength={80}
                            onChange={(e) => setNewApp({ ...newApp, name: e.target.value })}
                            required
                          />
                        </label>
                        <label className="field">
                          HTTPS address (optional)
                          <input
                            type="url"
                            value={newApp.embed_url}
                            maxLength={2048}
                            placeholder="https://app.yourbank.example/portal"
                            onChange={(e) => setNewApp({ ...newApp, embed_url: e.target.value })}
                          />
                        </label>
                        <label className="field">
                          Description
                          <input
                            value={newApp.description}
                            maxLength={500}
                            onChange={(e) => setNewApp({ ...newApp, description: e.target.value })}
                          />
                        </label>
                        <button className="btn btn-primary" type="submit" disabled={appBusy}>
                          {appBusy ? "Adding…" : "Add app"}
                        </button>
                      </form>

                      {apps.length > 0 && (
                        <>
                          <h4>Existing apps</h4>
                          <div className="table-wrap">
                            <table className="apps-table">
                              <thead>
                                <tr>
                                  <th>Name</th>
                                  <th>Source</th>
                                  <th>Active</th>
                                  <th />
                                </tr>
                              </thead>
                              <tbody>
                                {apps.map((app) => (
                                  <tr key={app.id}>
                                    <td>{app.name}</td>
                                    <td className="small">
                                      {app.has_bundle ? (
                                        <>
                                          Uploaded ZIP · {app.bundle_file_count} files
                                          <div className="mono muted">{app.bundle_sha256.slice(0, 16)}…</div>
                                        </>
                                      ) : (
                                        <span className="mono">{app.embed_url || "No source"}</span>
                                      )}
                                    </td>
                                    <td>
                                      <Badge value={app.is_active ? "active" : "disabled"} />
                                    </td>
                                    <td>
                                      <div className="row gap wrap">
                                        <button
                                          type="button"
                                          className="btn btn-ghost btn-sm"
                                          onClick={() => void openApp(app)}
                                        >
                                          Open
                                        </button>
                                        <button
                                          type="button"
                                          className="btn btn-ghost btn-sm"
                                          onClick={() => updateApp(app, { is_active: !app.is_active })}
                                        >
                                          {app.is_active ? "Disable" : "Enable"}
                                        </button>
                                        <label className="btn btn-ghost btn-sm" style={{ cursor: "pointer" }}>
                                          {appBusy ? "Uploading…" : app.has_bundle ? "Replace ZIP" : "Upload ZIP"}
                                          <input
                                            type="file"
                                            accept=".zip,application/zip"
                                            style={{ display: "none" }}
                                            onChange={(e) => {
                                              const input = e.currentTarget;
                                              const file = input.files?.[0];
                                              input.value = "";
                                              if (file) void uploadBundle(app, file);
                                            }}
                                          />
                                        </label>
                                        {app.has_bundle && isAnalyst && (
                                          <button
                                            type="button"
                                            className="btn btn-ghost btn-sm"
                                            onClick={() => void downloadBundle(app)}
                                          >
                                            Download ZIP
                                          </button>
                                        )}
                                        {app.has_bundle && (
                                          <button
                                            type="button"
                                            className="btn btn-ghost btn-sm"
                                            onClick={() => void removeBundle(app)}
                                          >
                                            Remove bundle
                                          </button>
                                        )}
                                        <button
                                          type="button"
                                          className="btn btn-ghost btn-sm"
                                          onClick={() => void removeApp(app)}
                                        >
                                          Remove app
                                        </button>
                                      </div>
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </>
                      )}
                    </Card>
                  )}
                </>
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
