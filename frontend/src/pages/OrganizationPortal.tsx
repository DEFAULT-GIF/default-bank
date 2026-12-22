import React, { useCallback, useEffect, useState } from "react";
import { Badge, Card, Empty, ErrorBox, EventTable, Icon, Spinner, StatCard, formatTime } from "../components/ui";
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
  const [demoApps, setDemoApps] = useState<
    Array<{ id: string; name: string; summary: string; description: string }>
  >([]);

  const selectedApp = apps.find((item) => item.id === selectedAppId) ?? null;

  const appCanOpen = (app: OrgApp) =>
    app.is_active && (app.has_bundle ? app.bundle_status === "approved" : Boolean(app.embed_url));
  const bundleStatusText = (app: OrgApp) => {
    if (!app.has_bundle) return "";
    if (app.bundle_status === "approved") return `Approved by ${app.bundle_approved_by}`;
    if (app.bundle_status === "rejected") return `Rejected: ${app.bundle_review_note || "No note"}`;
    if (app.bundle_status === "pending") {
      return `Uploaded by ${app.bundle_uploaded_by}. Waiting for a second admin to approve.`;
    }
    return "Not reviewed";
  };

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

  const loadDemoApps = useCallback(() => {
    if (!isAdmin) return;
    api<{ items: Array<{ id: string; name: string; summary: string; description: string }> }>(
      "/org/demo-apps",
    )
      .then((data) => setDemoApps(data.items))
      .catch(() => setDemoApps([]));
  }, [isAdmin]);

  useEffect(() => {
    loadSummary();
    loadUsers();
    loadApps();
    loadDemoApps();
  }, [loadSummary, loadUsers, loadApps, loadDemoApps, tick]);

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
    if (app.has_bundle && app.bundle_status !== "approved") {
      setAppMessage(
        app.bundle_status === "rejected"
          ? "This app bundle was rejected. Upload a new bundle for review."
          : "This app bundle is waiting for a second organization administrator to approve it.",
      );
      setSelectedAppId(null);
      setLaunchUrl("");
      setTab("apps");
      return;
    }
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

  const addDemoApp = async (demoId: string) => {
    setAppMessage("");
    setAppBusy(true);
    try {
      const created = await api<OrgApp>(`/org/demo-apps/${demoId}/import`, { method: "POST" });
      setAppMessage(
        `${created.name} added as pending review. A second organization administrator must approve it before it can open.`,
      );
      setTick((value) => value + 1);
    } catch (err: any) {
      setAppMessage(err.message ?? "Could not add the demo app.");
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
      const warnings = Number(updated.bundle_scan_summary?.warning_count ?? 0);
      setAppMessage(
        `App bundle saved as pending review: ${updated.bundle_file_count} files, ${updated.bundle_size_bytes} bytes, ` +
          `checksum ${String(updated.bundle_sha256).slice(0, 16)}…, scan warnings ${warnings}. ` +
          "A second organization administrator must approve it before it can open.",
      );
      setTick((value) => value + 1);
    } catch (err: any) {
      setAppMessage(err.message ?? "Could not upload the app bundle.");
    } finally {
      setAppBusy(false);
    }
  };

  const approveBundle = async (target: OrgApp) => {
    setAppMessage("");
    setAppBusy(true);
    try {
      await api(`/org/apps/${target.id}/bundle/approve`, { method: "POST" });
      setAppMessage("App bundle approved and published.");
      setTick((value) => value + 1);
    } catch (err: any) {
      setAppMessage(err.message ?? "Could not approve the app bundle.");
    } finally {
      setAppBusy(false);
    }
  };

  const rejectBundle = async (target: OrgApp) => {
    const note = window.prompt("Why is this bundle rejected? A short note helps the uploader.", "");
    if (note === null) return;
    setAppMessage("");
    setAppBusy(true);
    try {
      await api(`/org/apps/${target.id}/bundle/reject`, {
        method: "POST",
        body: { note },
      });
      setAppMessage("App bundle rejected.");
      setTick((value) => value + 1);
    } catch (err: any) {
      setAppMessage(err.message ?? "Could not reject the app bundle.");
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
              <div className="hero-card">
                <div className="hero-eyebrow">Organization workspace</div>
                <div className="hero-title">
                  Hello, {user?.full_name || user?.email?.split("@")[0] || "there"}
                </div>
                <div className="hero-value">{summary.stats.total_events.toLocaleString()}</div>
                <div className="hero-caption muted small">
                  events monitored · {summary.stats.open_incidents} open incident
                  {summary.stats.open_incidents === 1 ? "" : "s"}
                </div>
                <div className="hero-row">
                  <span className="hero-chip accent">{summary.organization.status}</span>
                  <span className="hero-chip">{summary.stats.users} team members</span>
                  <span className="hero-chip">{summary.stats.flagged_events} flagged</span>
                </div>
              </div>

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
                      {selectedApp.has_bundle &&
                        selectedApp.bundle_status === "approved" &&
                        isAnalyst && (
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
                                  <strong>{app.name}</strong>{" "}
                                  {app.is_demo && <Badge value="demo" title="Built-in sample app. No real money." />}
                                  {app.description && <div className="small muted">{app.description}</div>}
                                </td>
                                <td className="small">
                                  {app.has_bundle ? (
                                    <>
                                      Hosted bundle · {app.bundle_file_count} files
                                      <div className="mono muted">{app.bundle_sha256.slice(0, 16)}…</div>
                                      {app.is_demo && <div className="small muted">Demo only · No real money</div>}
                                      {isAdmin && (
                                        <div className="small muted">{bundleStatusText(app)}</div>
                                      )}
                                    </>
                                  ) : app.embed_url ? (
                                    <span className="mono">{app.embed_url}</span>
                                  ) : (
                                    <span className="muted">No link or bundle yet</span>
                                  )}
                                </td>
                                <td>
                                  <Badge value={app.is_active ? "active" : "disabled"} />
                                  {app.has_bundle && app.bundle_status && (
                                    <div style={{ marginTop: 4 }}>
                                      <Badge value={app.bundle_status} />
                                    </div>
                                  )}
                                </td>
                                <td>
                                  <button
                                    type="button"
                                    className="btn btn-primary btn-sm"
                                    disabled={!appCanOpen(app)}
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
                        Every upload is scanned for malware patterns and unsafe code. A second organization
                        administrator must approve the bundle before it can open or be downloaded. Uploaded apps
                        are stored by DEFAULT BANK, served from a signed short-lived link in a sandboxed frame,
                        and downloaded as a ZIP named after your bank. Downloads are audited.
                      </p>
                      {demoApps.length > 0 && (
                        <>
                          <h4>Built-in demo apps</h4>
                          <p className="small muted">
                            Static sample apps with fake data and no real money. They pass through the same
                            security scan and need approval by a second organization admin before they open.
                          </p>
                          <div className="row gap wrap">
                            {demoApps.map((demo) => (
                              <button
                                key={demo.id}
                                type="button"
                                className="btn btn-ghost btn-sm"
                                title={demo.summary}
                                disabled={appBusy}
                                onClick={() => void addDemoApp(demo.id)}
                              >
                                + {demo.name}
                              </button>
                            ))}
                          </div>
                        </>
                      )}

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
                                    <td>
                                      {app.name}{" "}
                                      {app.is_demo && <Badge value="demo" title="Built-in sample app. No real money." />}
                                    </td>
                                    <td className="small">
                                      {app.has_bundle ? (
                                        <>
                                          {app.is_demo ? "Built-in demo" : "Uploaded ZIP"} · {app.bundle_file_count} files
                                          {app.is_demo && <div className="small muted">No real money · Fake sample data</div>}
                                          <div className="mono muted">{app.bundle_sha256.slice(0, 16)}…</div>
                                          <div className="small muted">{bundleStatusText(app)}</div>
                                          {Boolean(app.bundle_scan_summary?.warning_count) && (
                                            <div className="small muted">
                                              Scan warnings: {app.bundle_scan_summary?.warning_count}
                                              {(app.bundle_scan_summary?.findings ?? [])
                                                .slice(0, 3)
                                                .map((finding) => ` · ${finding.rule} (${finding.file})`)
                                                .join("")}
                                            </div>
                                          )}
                                        </>
                                      ) : (
                                        <span className="mono">{app.embed_url || "No source"}</span>
                                      )}
                                    </td>
                                    <td>
                                      <Badge value={app.is_active ? "active" : "disabled"} />
                                      {app.has_bundle && app.bundle_status && (
                                        <div style={{ marginTop: 4 }}>
                                          <Badge value={app.bundle_status} />
                                        </div>
                                      )}
                                    </td>
                                    <td>
                                      <div className="row gap wrap">
                                        <button
                                          type="button"
                                          className="btn btn-ghost btn-sm"
                                          disabled={!appCanOpen(app)}
                                          onClick={() => void openApp(app)}
                                        >
                                          Open
                                        </button>
                                        {app.has_bundle &&
                                          app.bundle_status === "pending" &&
                                          app.bundle_uploaded_by !== user?.email && (
                                            <>
                                              <button
                                                type="button"
                                                className="btn btn-primary btn-sm"
                                                disabled={appBusy}
                                                onClick={() => void approveBundle(app)}
                                              >
                                                Approve publish
                                              </button>
                                              <button
                                                type="button"
                                                className="btn btn-ghost btn-sm"
                                                disabled={appBusy}
                                                onClick={() => void rejectBundle(app)}
                                              >
                                                Reject
                                              </button>
                                            </>
                                          )}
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
                                        {app.has_bundle &&
                                          app.bundle_status === "approved" &&
                                          isAnalyst && (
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

      <nav className="bottom-nav" aria-label="Portal navigation">
        <button
          type="button"
          className={`bottom-nav-item ${tab === "overview" ? "active" : ""}`}
          onClick={() => {
            setTab("overview");
            setMenuOpen(false);
          }}
        >
          <span className="bottom-nav-icon"><Icon name="home" /></span>
          <span>Overview</span>
        </button>
        <button
          type="button"
          className={`bottom-nav-item ${tab === "apps" ? "active" : ""}`}
          onClick={showAppList}
        >
          <span className="bottom-nav-icon"><Icon name="apps" /></span>
          <span>Bank apps</span>
        </button>
        <button
          type="button"
          className={`bottom-nav-item ${menuOpen ? "active" : ""}`}
          onClick={() => setMenuOpen((open) => !open)}
        >
          <span className="bottom-nav-icon"><Icon name="shield" /></span>
          <span>Workspace</span>
        </button>
        <button type="button" className="bottom-nav-item" onClick={() => void logout()}>
          <span className="bottom-nav-icon"><Icon name="menu" /></span>
          <span>Log out</span>
        </button>
      </nav>
    </div>
  );
}
