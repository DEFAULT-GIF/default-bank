import React, { useCallback, useEffect, useState } from "react";
import { Badge, Card, Empty, ErrorBox, Spinner, formatTime } from "../components/ui";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";
import type { Device } from "../types";
import { ModuleDashboard } from "./ModuleDashboard";

export function Identity() {
  const { can } = useAuth();
  const writer = can("admin", "analyst");
  const [devices, setDevices] = useState<Device[]>([]);
  const [devicesError, setDevicesError] = useState("");
  const [form, setForm] = useState({ device_id: "", entity_id: "user:sim-1", hostname: "", os_name: "Windows", trusted: false, notes: "" });
  const [formError, setFormError] = useState("");
  const [formMessage, setFormMessage] = useState("");
  const [sessions, setSessions] = useState<any[]>([]);
  const [sessionsError, setSessionsError] = useState("");
  const [tick, setTick] = useState(0);

  const loadDevices = useCallback(() => {
    setDevicesError("");
    api<{ items: Device[] }>("/identity/devices")
      .then((data) => setDevices(data.items))
      .catch((err) => setDevicesError(err.message));
  }, []);

  useEffect(() => {
    loadDevices();
  }, [loadDevices, tick]);

  useEffect(() => {
    if (can("admin")) {
      setSessionsError("");
      api<{ items: any[] }>("/identity/sessions")
        .then((data) => setSessions(data.items))
        .catch((err) => setSessionsError(err.message));
    }
  }, [can, tick]);

  const registerDevice = async (event: React.FormEvent) => {
    event.preventDefault();
    setFormError("");
    setFormMessage("");
    try {
      const result = await api("/identity/devices", { method: "POST", body: form });
      setFormMessage(
        `Device ${result.device.device_id} registered. Event risk score: ${result.event.risk_score}.`
      );
      setForm({ ...form, device_id: "", hostname: "" });
      setTick((value) => value + 1);
    } catch (err: any) {
      setFormError(err.message);
    }
  };

  const revoke = async (sessionId: string) => {
    try {
      await api(`/identity/sessions/${sessionId}/revoke`, { method: "POST" });
      setTick((value) => value + 1);
    } catch (err: any) {
      setSessionsError(err.message);
    }
  };

  return (
    <ModuleDashboard
      module="identity"
      title="Identity and access monitoring"
      description="Authentication monitoring, device registration, session lifecycle and role changes. Sign-ins from the console appear here as real events."
    >
      <div className="grid grid-2">
        <Card title=" Registered devices">
          {devicesError && <ErrorBox message={devicesError} onRetry={loadDevices} />}
          {devices.length === 0 ? (
            <Empty text="No devices registered yet." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Device</th>
                    <th>Entity</th>
                    <th>Host</th>
                    <th>OS</th>
                    <th>Trusted</th>
                    <th>Registered</th>
                  </tr>
                </thead>
                <tbody>
                  {devices.map((device) => (
                    <tr key={device.id}>
                      <td className="mono small">{device.device_id}</td>
                      <td className="mono small">{device.entity_id}</td>
                      <td>{device.hostname || "—"}</td>
                      <td>{device.os_name || "—"}</td>
                      <td><Badge value={device.trusted ? "active" : "medium"} /></td>
                      <td className="small nowrap">{formatTime(device.registered_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card title="Register a device" subtitle="Unrecognized devices generate monitoring events.">
          {!writer && <div className="error-box">Device registration needs the analyst or admin role.</div>}
          <form className="form-grid" onSubmit={registerDevice}>
            <label className="field">
              Device ID
              <input value={form.device_id} onChange={(e) => setForm({ ...form, device_id: e.target.value })} disabled={!writer} required />
            </label>
            <label className="field">
              Account entity ID
              <input value={form.entity_id} onChange={(e) => setForm({ ...form, entity_id: e.target.value })} disabled={!writer} required />
            </label>
            <label className="field">
              Hostname
              <input value={form.hostname} onChange={(e) => setForm({ ...form, hostname: e.target.value })} disabled={!writer} />
            </label>
            <label className="field">
              Operating system
              <input value={form.os_name} onChange={(e) => setForm({ ...form, os_name: e.target.value })} disabled={!writer} />
            </label>
            <label className="checkbox-row">
              <input type="checkbox" checked={form.trusted} onChange={(e) => setForm({ ...form, trusted: e.target.checked })} disabled={!writer} />
              Mark as trusted
            </label>
            <button className="btn btn-primary" type="submit" disabled={!writer}>
              Register device
            </button>
          </form>
          {formError && <div style={{ marginTop: 10 }}><ErrorBox message={formError} /></div>}
          {formMessage && <div className="success-box" style={{ marginTop: 10 }}>{formMessage}</div>}
        </Card>
      </div>

      {can("admin") && (
        <Card title="Active console sessions" subtitle="Admin only. Revoking a session invalidates its tokens immediately.">
          {sessionsError && <ErrorBox message={sessionsError} />}
          {sessions.length === 0 ? (
            <Empty text="No sessions recorded." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>User</th>
                    <th>IP address</th>
                    <th>Created</th>
                    <th>Expires</th>
                    <th>State</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {sessions.map((session) => (
                    <tr key={session.id}>
                      <td className="mono small">{session.user_id.slice(0, 8)}…</td>
                      <td className="mono small">{session.ip_address}</td>
                      <td className="small nowrap">{formatTime(session.created_at)}</td>
                      <td className="small nowrap">{formatTime(session.expires_at)}</td>
                      <td><Badge value={session.active ? "active" : "closed"} /></td>
                      <td>
                        {session.active && (
                          <button className="btn btn-danger btn-sm" onClick={() => revoke(session.id)}>
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}
    </ModuleDashboard>
  );
}
