import React, { useCallback, useEffect, useState } from "react";
import { Badge, Card, Empty, ErrorBox, EventTable, Spinner, StatCard, formatTime } from "../components/ui";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";
import type { ApiUser, Incident, Organization, SecurityEvent } from "../types";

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

  useEffect(() => {
    loadSummary();
    loadUsers();
  }, [loadSummary, loadUsers, tick]);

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

  return (
    <div className="shell">
      <aside className="sidebar open">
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
            <span className="nav-link active">Organization overview</span>
            <span className="nav-link">Scoped to your organization only</span>
          </div>
        </nav>
        <div className="sidebar-foot">
          <span className="small muted">Defensive research build. No live financial systems.</span>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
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

          {summary && (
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
        </main>
      </div>
    </div>
  );
}
