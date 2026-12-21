import React, { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  Badge,
  Card,
  Empty,
  ErrorBox,
  EventDrawer,
  EventTable,
  Spinner,
  formatTime,
} from "../components/ui";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";
import type { Incident, SecurityEvent } from "../types";

const ACTION_TYPES = [
  "block_account",
  "reset_credentials",
  "block_ip",
  "block_indicator",
  "isolate_device",
  "freeze_beneficiary",
  "notify_customer",
  "preserve_evidence",
];

export function IncidentDetail() {
  const { incidentId } = useParams();
  const { can } = useAuth();
  const writer = can("admin", "analyst");
  const admin = can("admin");
  const [incident, setIncident] = useState<Incident | null>(null);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [statusForm, setStatusForm] = useState({ status: "", severity: "", assigned_to: "" });
  const [actionForm, setActionForm] = useState({ action_type: "preserve_evidence", description: "" });
  const [note, setNote] = useState("");

  const load = useCallback(() => {
    if (!incidentId) return;
    setError("");
    api<Incident>(`/incidents/${incidentId}`)
      .then((data) => {
        setIncident(data);
        setStatusForm({
          status: data.status,
          severity: data.severity,
          assigned_to: data.assigned_to ?? "",
        });
      })
      .catch((err) => setError(err.message));
  }, [incidentId]);

  useEffect(() => {
    load();
  }, [load]);

  if (error && !incident) {
    return (
      <div className="stack">
        <ErrorBox message={error} onRetry={load} />
        <Link to="/incidents">← Back to incidents</Link>
      </div>
    );
  }
  if (!incident) {
    return <Spinner label="Loading incident…" />;
  }

  const saveStatus = async (event: React.FormEvent) => {
    event.preventDefault();
    setMessage("");
    try {
      await api(`/incidents/${incident.id}`, {
        method: "PATCH",
        body: {
          status: statusForm.status,
          severity: statusForm.severity,
          assigned_to: statusForm.assigned_to,
        },
      });
      setMessage("Incident updated.");
      load();
    } catch (err: any) {
      setMessage(err.message);
    }
  };

  const requestAction = async (event: React.FormEvent) => {
    event.preventDefault();
    setMessage("");
    try {
      await api(`/incidents/${incident.id}/actions`, { method: "POST", body: actionForm });
      setActionForm({ ...actionForm, description: "" });
      setMessage("Action requested. It waits for approval by a different administrator.");
      load();
    } catch (err: any) {
      setMessage(err.message);
    }
  };

  const decide = async (actionId: string, approve: boolean) => {
    setMessage("");
    try {
      await api(`/incidents/${incident.id}/actions/${actionId}/decision`, {
        method: "POST",
        body: { approve, note },
      });
      setNote("");
      load();
    } catch (err: any) {
      setMessage(err.message);
    }
  };

  const execute = async (actionId: string) => {
    setMessage("");
    try {
      const result = await api(`/incidents/${incident.id}/actions/${actionId}/execute`, { method: "POST" });
      setMessage(result.note);
      load();
    } catch (err: any) {
      setMessage(err.message);
    }
  };

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <Link className="small" to="/incidents">← All incidents</Link>
          <h1 style={{ marginTop: 6 }}>
            <span className="mono">{incident.incident_number}</span> — {incident.title}
          </h1>
          <p>
            {incident.description || "No description."}
          </p>
        </div>
        <div className="row gap wrap">
          <Badge value={incident.severity} />
          <Badge value={incident.status} />
          <Badge value={incident.classification} />
        </div>
      </div>

      {message && <div className="error-box">{message}</div>}

      <div className="grid grid-4">
        <div className="stat-card tone-high"><span className="stat-label">Risk score</span><span className="stat-value">{incident.risk_score.toFixed(1)}</span></div>
        <div className="stat-card"><span className="stat-label">Entity</span><span className="stat-value" style={{ fontSize: 15 }}>{incident.entity_id || "—"}</span></div>
        <div className="stat-card"><span className="stat-label">Assigned to</span><span className="stat-value" style={{ fontSize: 15 }}>{incident.assigned_to ?? "unassigned"}</span></div>
        <div className="stat-card"><span className="stat-label">Updated</span><span className="stat-value" style={{ fontSize: 15 }}>{formatTime(incident.updated_at)}</span></div>
      </div>

      <div className="grid grid-2">
        <Card title="Triage and assignment" subtitle="Analysts and admins can update the workflow state.">
          {!writer && <p className="small muted">Requires the analyst or admin role.</p>}
          <form className="form-grid" onSubmit={saveStatus}>
            <label className="field">
              Status
              <select value={statusForm.status} onChange={(e) => setStatusForm({ ...statusForm, status: e.target.value })} disabled={!writer}>
                {["open", "triaged", "investigating", "contained", "resolved", "closed"].map((item) => (
                  <option key={item} value={item}>{item}</option>
                ))}
              </select>
            </label>
            <label className="field">
              Severity
              <select value={statusForm.severity} onChange={(e) => setStatusForm({ ...statusForm, severity: e.target.value })} disabled={!writer}>
                {["low", "medium", "high", "critical"].map((item) => (
                  <option key={item} value={item}>{item}</option>
                ))}
              </select>
            </label>
            <label className="field">
              Assignee email
              <input placeholder="analyst@example.org" value={statusForm.assigned_to} onChange={(e) => setStatusForm({ ...statusForm, assigned_to: e.target.value })} disabled={!writer} />
            </label>
            <button className="btn btn-primary" type="submit" disabled={!writer}>Save</button>
          </form>
        </Card>

        <Card title="Response recommendations" subtitle="Generated from the source module. Human review is required.">
          {incident.recommendations.length === 0 ? (
            <Empty text="No recommendations recorded." />
          ) : (
            <ul className="plain-list">
              {incident.recommendations.map((item, index) => (
                <li key={index}>{item}</li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card title="Evidence events" subtitle="Preserved event references. Click a row for the full explanation.">
        {incident.events && incident.events.length > 0 ? (
          <EventTable events={incident.events as SecurityEvent[]} onSelect={setSelected} />
        ) : (
          <Empty text="No evidence events attached." />
        )}
      </Card>

      <Card
        title="Response actions"
        subtitle="Consequential actions need a request by an analyst/admin and approval by a different administrator (four-eyes rule). Execution is simulated only."
      >
        {incident.actions.length === 0 ? (
          <Empty text="No actions requested for this incident." />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Description</th>
                  <th>Status</th>
                  <th>Requested by</th>
                  <th>Approved by</th>
                  <th>Note</th>
                  <th>Timeline</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {incident.actions.map((action) => (
                  <tr key={action.id}>
                    <td className="mono small">{action.action_type}</td>
                    <td className="small">{action.description || "—"}</td>
                    <td><Badge value={action.status} /></td>
                    <td className="small">{action.requested_by}</td>
                    <td className="small">{action.approved_by ?? "—"}</td>
                    <td className="small">{action.decision_note || "—"}</td>
                    <td className="small nowrap">
                      requested {formatTime(action.created_at)}
                      {action.decided_at && <><br />decided {formatTime(action.decided_at)}</>}
                      {action.executed_at && <><br />executed {formatTime(action.executed_at)}</>}
                    </td>
                    <td>
                      {admin && action.status === "pending_approval" && (
                        <div className="row gap wrap">
                          <input
                            placeholder="Decision note"
                            value={note}
                            onChange={(e) => setNote(e.target.value)}
                            style={{ width: 130 }}
                          />
                          <button className="btn btn-primary btn-sm" onClick={() => decide(action.id, true)}>Approve</button>
                          <button className="btn btn-danger btn-sm" onClick={() => decide(action.id, false)}>Reject</button>
                        </div>
                      )}
                      {admin && action.status === "approved" && (
                        <button className="btn btn-primary btn-sm" onClick={() => execute(action.id)}>
                          Execute (simulated)
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <h4>Request an action</h4>
        {!writer && <p className="small muted">Requesting actions needs the analyst or admin role. Approval needs a different admin.</p>}
        <form className="form-grid" onSubmit={requestAction}>
          <label className="field">
            Action type
            <select value={actionForm.action_type} onChange={(e) => setActionForm({ ...actionForm, action_type: e.target.value })} disabled={!writer}>
              {ACTION_TYPES.map((item) => (
                <option key={item} value={item}>{item.replace(/_/g, " ")}</option>
              ))}
            </select>
          </label>
          <label className="field">
            Description and target
            <input value={actionForm.description} onChange={(e) => setActionForm({ ...actionForm, description: e.target.value })} disabled={!writer} />
          </label>
          <button className="btn btn-primary" type="submit" disabled={!writer}>Request approval</button>
        </form>
      </Card>

      <EventDrawer eventId={selected} onClose={() => setSelected(null)} onChanged={load} />
    </div>
  );
}
