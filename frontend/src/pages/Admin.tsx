import React, { useCallback, useEffect, useState } from "react";
import { Badge, Card, Empty, ErrorBox, Spinner, formatTime } from "../components/ui";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";
import type { ApiUser, Organization } from "../types";

interface Scenario {
  name: string;
  title: string;
  description: string;
  module: string;
  event_count: number;
}

interface AttackPattern {
  id: string;
  name: string;
  scenario: string;
  description: string;
  defensive_goal: string;
  tactics: Array<{ id: string; name: string }>;
  techniques: Array<{ id: string; name: string; tactic?: string }>;
  expected_rules: string[];
}

export function Admin() {
  const { user, can } = useAuth();
  const admin = can("admin");
  const analyst = can("admin", "analyst");
  const [users, setUsers] = useState<ApiUser[]>([]);
  const [usersError, setUsersError] = useState("");
  const [userMessage, setUserMessage] = useState("");
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [orgError, setOrgError] = useState("");
  const [orgMessage, setOrgMessage] = useState("");
  const [newUser, setNewUser] = useState({ email: "", full_name: "", password: "", role: "viewer" });
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [scenarioError, setScenarioError] = useState("");
  const [entity, setEntity] = useState("sim-demo");
  const [running, setRunning] = useState<string | null>(null);
  const [lastRun, setLastRun] = useState<any | null>(null);
  const [patterns, setPatterns] = useState<AttackPattern[]>([]);
  const [patternError, setPatternError] = useState("");
  const [replaying, setReplaying] = useState<string | null>(null);
  const [replayResult, setReplayResult] = useState<any | null>(null);
  const [tick, setTick] = useState(0);

  const loadUsers = useCallback(() => {
    if (!admin) return;
    setUsersError("");
    api<{ items: ApiUser[] }>("/users")
      .then((data) => setUsers(data.items))
      .catch((err) => setUsersError(err.message));
  }, [admin]);

  const loadOrganizations = useCallback(() => {
    if (!admin) return;
    setOrgError("");
    api<{ items: Organization[] }>("/organizations")
      .then((data) => setOrganizations(data.items))
      .catch((err) => setOrgError(err.message));
  }, [admin]);

  useEffect(() => {
    loadUsers();
    loadOrganizations();
  }, [loadUsers, loadOrganizations, tick]);

  useEffect(() => {
    api<{ items: Scenario[] }>("/simulation/scenarios")
      .then((data) => setScenarios(data.items))
      .catch((err) => setScenarioError(err.message));
    api<{ items: AttackPattern[] }>("/simulation/attack-patterns")
      .then((data) => setPatterns(data.items))
      .catch((err) => setPatternError(err.message));
  }, []);

  const createUser = async (event: React.FormEvent) => {
    event.preventDefault();
    setUserMessage("");
    try {
      await api("/users", { method: "POST", body: newUser });
      setNewUser({ email: "", full_name: "", password: "", role: "viewer" });
      setUserMessage("User created.");
      setTick((value) => value + 1);
    } catch (err: any) {
      setUserMessage(err.message);
    }
  };

  const updateUser = async (target: ApiUser, changes: Record<string, unknown>) => {
    setUserMessage("");
    const needsStepUp = "role" in changes || ("is_active" in changes && target.role === "admin");
    const body: Record<string, unknown> = { ...changes };
    if (needsStepUp) {
      const proof = window.prompt(
        "Confirm your identity to change roles or admin status.\n" +
          "Enter your current password (or a 6-digit TOTP code):"
      );
      if (!proof) {
        setUserMessage("Change cancelled: step-up verification is required.");
        return;
      }
      if (/^\d{6}$/.test(proof.trim()) && user?.mfa_enabled) {
        body.totp_code = proof.trim();
      } else {
        body.current_password = proof;
      }
    }
    try {
      await api(`/users/${target.id}`, { method: "PATCH", body });
      setTick((value) => value + 1);
    } catch (err: any) {
      setUserMessage(err.message);
    }
  };

  const updateOrganization = async (target: Organization, status: string) => {
    setOrgMessage("");
    try {
      await api(`/organizations/${target.id}`, { method: "PATCH", body: { status } });
      setOrgMessage(
        status === "active"
          ? `Approved ${target.name}. Waiting organization administrators are now active.`
          : `Updated ${target.name} to ${status}. Organization sessions are revoked for suspended or rejected organizations.`
      );
      setTick((value) => value + 1);
    } catch (err: any) {
      setOrgMessage(err.message ?? "Could not update the organization.");
    }
  };

  const runScenario = async (name: string) => {
    setRunning(name);
    setScenarioError("");
    setLastRun(null);
    try {
      setLastRun(await api("/simulation/run", { method: "POST", body: { scenario: name, entity_id: entity || undefined } }));
    } catch (err: any) {
      setScenarioError(err.message);
    } finally {
      setRunning(null);
    }
  };

  const runReplay = async (patternId: string) => {
    setReplaying(patternId);
    setPatternError("");
    setReplayResult(null);
    try {
      setReplayResult(
        await api(`/simulation/attack-patterns/${patternId}/replay`, { method: "POST", body: {} })
      );
    } catch (err: any) {
      setPatternError(err.message);
    } finally {
      setReplaying(null);
    }
  };

  const runReplayAll = async () => {
    setReplaying("all");
    setPatternError("");
    setReplayResult(null);
    try {
      setReplayResult(
        await api("/simulation/attack-patterns/replay-all", { method: "POST", body: {} })
      );
    } catch (err: any) {
      setPatternError(err.message);
    } finally {
      setReplaying(null);
    }
  };

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>System administration</h1>
          <p>
            User and role management for administrators, plus the controlled security testing runner.
            Scenarios generate clearly labeled synthetic events and demonstrate detection end to
            end.
          </p>
        </div>
      </div>

      <Card
        title="Controlled security testing — scenario runner"
        subtitle="Every generated event is marked synthetic. Run scenarios to demonstrate detection, risk scoring, correlation and incident creation."
      >
        {scenarioError && <ErrorBox message={scenarioError} />}
        {!analyst && <div className="error-box">Running scenarios needs the analyst or admin role.</div>}
        <div className="form-grid" style={{ marginBottom: 12 }}>
          <label className="field">
            Entity suffix (replaces {"{entity}"})
            <input value={entity} onChange={(e) => setEntity(e.target.value)} />
          </label>
        </div>
        {scenarios.length === 0 && !scenarioError ? (
          <Spinner label="Loading scenarios…" />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Scenario</th>
                  <th>Module</th>
                  <th>Description</th>
                  <th className="num">Events</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {scenarios.map((scenario) => (
                  <tr key={scenario.name}>
                    <td>
                      <strong>{scenario.title}</strong>
                      <div className="mono small muted">{scenario.name}</div>
                    </td>
                    <td>{scenario.module}</td>
                    <td className="small">{scenario.description}</td>
                    <td className="num">{scenario.event_count}</td>
                    <td>
                      <button className="btn btn-primary btn-sm" disabled={!analyst || running !== null} onClick={() => runScenario(scenario.name)}>
                        {running === scenario.name ? "Running…" : "Run"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {lastRun && (
          <div className="result-box">
            <div className="row gap wrap" style={{ marginBottom: 8 }}>
              <strong>{lastRun.title}</strong>
              <Badge value="synthetic" />
              <span className="muted small">scenario {lastRun.scenario}</span>
            </div>
            <div className="grid grid-4" style={{ marginBottom: 10 }}>
              <div className="stat-card"><span className="stat-label">Events ingested</span><span className="stat-value">{lastRun.ingested}</span></div>
              <div className="stat-card tone-high"><span className="stat-label">Flagged (50+)</span><span className="stat-value">{lastRun.flagged}</span></div>
              <div className="stat-card tone-critical"><span className="stat-label">Max risk score</span><span className="stat-value">{lastRun.max_risk_score}</span></div>
              <div className="stat-card"><span className="stat-label">Correlated events</span><span className="stat-value">{lastRun.correlated_events.length}</span></div>
            </div>
            {lastRun.incidents.length > 0 ? (
              <p className="small">
                Incidents:{" "}
                {lastRun.incidents.map((item: any) => (
                  <a key={item.id} href={`/incidents/${item.id}`} style={{ marginRight: 10 }}>
                    {item.incident_number}
                  </a>
                ))}
              </p>
            ) : (
              <p className="small muted">No incident passed the auto-open threshold for this scenario.</p>
            )}
            <details>
              <summary className="small">Per-event detection summary</summary>
              <div className="table-wrap" style={{ marginTop: 8 }}>
                <table>
                  <thead>
                    <tr>
                      <th>Module</th>
                      <th>Category</th>
                      <th>Entity</th>
                      <th>Rule</th>
                      <th className="num">Risk</th>
                      <th>Severity</th>
                      <th>Correlated</th>
                    </tr>
                  </thead>
                  <tbody>
                    {lastRun.events.map((item: any) => (
                      <tr key={item.event_id}>
                        <td>{item.source_module}</td>
                        <td>{item.category}</td>
                        <td className="mono small">{item.entity_id}</td>
                        <td className="mono small">{item.rule_id ?? "—"}</td>
                        <td className="num">{item.risk_score.toFixed(1)}</td>
                        <td><Badge value={item.severity} /></td>
                        <td>{item.correlated ? "yes" : "no"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
          </div>
        )}
      </Card>

      <Card
        title="Attack-pattern replay"
        subtitle="Defensive lab replay: maps attacker techniques to synthetic scenarios, replays them locally and reports any expected detection rule that did not fire. No network traffic and no real target."
        actions={
          <button className="btn btn-primary btn-sm" disabled={!analyst || replaying !== null} onClick={runReplayAll}>
            {replaying === "all" ? "Replaying…" : "Replay all patterns"}
          </button>
        }
      >
        {patternError && <ErrorBox message={patternError} />}
        {!analyst && (
          <div className="error-box">Running attack-pattern replays needs the analyst or admin role.</div>
        )}
        {patterns.length === 0 && !patternError ? (
          <Spinner label="Loading attack patterns…" />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Pattern</th>
                  <th>Attacker techniques (for mapping)</th>
                  <th>Expected rules</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {patterns.map((pattern) => (
                  <tr key={pattern.id}>
                    <td>
                      <strong>{pattern.name}</strong>
                      <div className="mono small muted">{pattern.id} · scenario {pattern.scenario}</div>
                      <div className="small muted">{pattern.defensive_goal}</div>
                    </td>
                    <td className="small">
                      {pattern.techniques.map((technique) => (
                        <div key={technique.id}>
                          <span className="mono">{technique.id}</span> {technique.name}
                        </div>
                      ))}
                    </td>
                    <td className="mono small">{pattern.expected_rules.join(", ")}</td>
                    <td>
                      <button
                        className="btn btn-primary btn-sm"
                        disabled={!analyst || replaying !== null}
                        onClick={() => runReplay(pattern.id)}
                      >
                        {replaying === pattern.id ? "Replaying…" : "Replay"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {replayResult && (
          <div className="result-box">
            <div className="row gap wrap" style={{ marginBottom: 8 }}>
              <strong>{replayResult.pattern ? replayResult.pattern.name : "All attack patterns"}</strong>
              <Badge value={replayResult.coverage === 100 ? "covered" : "gaps_found"} />
              <span className="muted small">Coverage {replayResult.coverage}%</span>
              <Badge value="synthetic" />
            </div>
            {replayResult.pattern ? (
              <>
                <p className="small">
                  Expected: <span className="mono">{replayResult.expected_rules.join(", ")}</span> · detected:{" "}
                  <span className="mono">{replayResult.detected_rules.join(", ") || "none"}</span>
                </p>
                <p className="small">
                  Events ingested <strong>{replayResult.ingested}</strong> · flagged <strong>{replayResult.flagged}</strong> · max risk{" "}
                  <strong>{replayResult.max_risk_score}</strong>
                </p>
                {replayResult.missed_rules.length > 0 ? (
                  <div className="error-box">
                    Detection gaps: {replayResult.missed_rules.join(", ")}. These expected rules did not fire.
                  </div>
                ) : (
                  <p className="small muted">All expected detection rules fired for this replay.</p>
                )}
              </>
            ) : (
              <>
                <p className="small">
                  Replayed <strong>{replayResult.patterns}</strong> patterns · gaps found:{" "}
                  <strong>{replayResult.gaps.length}</strong>
                </p>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Pattern</th>
                        <th className="num">Coverage</th>
                        <th>Detected</th>
                        <th>Missed</th>
                      </tr>
                    </thead>
                    <tbody>
                      {replayResult.items.map((item: any) => (
                        <tr key={item.pattern.id}>
                          <td>{item.pattern.name}</td>
                          <td className="num">{item.coverage}%</td>
                          <td className="mono small">{item.detected_rules.join(", ") || "—"}</td>
                          <td className="mono small">{item.missed_rules.join(", ") || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </div>
        )}
      </Card>

      <Card
        title="Organizations (banks and offices)"
        subtitle="Approve or suspend organization applications. Approving activates waiting organization administrators. Suspending or rejecting disables all organization users and revokes their sessions."
      >
        {!admin ? (
          <div className="error-box">Organization administration requires the admin role.</div>
        ) : (
          <>
            {orgError && <ErrorBox message={orgError} onRetry={loadOrganizations} />}
            {orgMessage && <div className="result-box">{orgMessage}</div>}
            {organizations.length === 0 && !orgError ? (
              <Empty text="No organizations have applied yet." />
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Organization</th>
                      <th>Contact</th>
                      <th>Status</th>
                      <th className="num">Users</th>
                      <th>Applied</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {organizations.map((item) => (
                      <tr key={item.id}>
                        <td>
                          <strong>{item.name}</strong>
                          <div className="mono small muted">{item.slug}</div>
                        </td>
                        <td className="small">{item.contact_email}</td>
                        <td><Badge value={item.status} /></td>
                        <td className="num">{item.user_count ?? "—"}</td>
                        <td className="small nowrap">{formatTime(item.created_at)}</td>
                        <td>
                          <div className="row gap wrap">
                            {(item.status === "pending" || item.status === "suspended" || item.status === "rejected") && (
                              <button className="btn btn-primary btn-sm" onClick={() => updateOrganization(item, "active")}>
                                Approve
                              </button>
                            )}
                            {item.status === "pending" && (
                              <button className="btn btn-danger btn-sm" onClick={() => updateOrganization(item, "rejected")}>
                                Reject
                              </button>
                            )}
                            {item.status === "active" && (
                              <button className="btn btn-danger btn-sm" onClick={() => updateOrganization(item, "suspended")}>
                                Suspend
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </Card>

      <Card title="Users and roles" subtitle="Admin only. Password policy: 12+ characters with upper, lower and digit.">
        {!admin ? (
          <div className="error-box">User administration requires the admin role.</div>
        ) : (
          <>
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
                      <th>Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {users.map((item) => (
                      <tr key={item.id}>
                        <td>{item.email}{item.id === user?.id && <span className="muted small"> (you)</span>}</td>
                        <td>{item.full_name || "—"}</td>
                        <td>
                          <select
                            value={item.role}
                            disabled={item.id === user?.id}
                            onChange={(e) => updateUser(item, { role: e.target.value })}
                            style={{ width: 120 }}
                          >
                            {["admin", "analyst", "auditor", "viewer"].map((role) => (
                              <option key={role} value={role}>{role}</option>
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
                        <td><Badge value={item.mfa_enabled ? "active" : "disabled"} /></td>
                        <td className="small nowrap">{formatTime(item.last_login_at)}</td>
                        <td className="small nowrap">{formatTime(item.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <h4>Create user</h4>
            <form className="form-grid" onSubmit={createUser}>
              <label className="field">
                Email
                <input type="email" value={newUser.email} onChange={(e) => setNewUser({ ...newUser, email: e.target.value })} required />
              </label>
              <label className="field">
                Full name
                <input value={newUser.full_name} onChange={(e) => setNewUser({ ...newUser, full_name: e.target.value })} />
              </label>
              <label className="field">
                Password
                <input type="password" value={newUser.password} onChange={(e) => setNewUser({ ...newUser, password: e.target.value })} required autoComplete="new-password" />
              </label>
              <label className="field">
                Role
                <select value={newUser.role} onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}>
                  {["viewer", "analyst", "auditor", "admin"].map((role) => (
                    <option key={role} value={role}>{role}</option>
                  ))}
                </select>
              </label>
              <button className="btn btn-primary" type="submit">Create user</button>
            </form>
          </>
        )}
      </Card>
    </div>
  );
}
