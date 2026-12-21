import React, { useCallback, useEffect, useState } from "react";
import { Badge, Card, Empty, ErrorBox, Spinner, formatTime } from "../components/ui";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";
import type { BackupRecord, DrTestRecord } from "../types";

export function Recovery() {
  const { can } = useAuth();
  const admin = can("admin");
  const [status, setStatus] = useState<any | null>(null);
  const [statusError, setStatusError] = useState("");
  const [backups, setBackups] = useState<BackupRecord[]>([]);
  const [drTests, setDrTests] = useState<DrTestRecord[]>([]);
  const [message, setMessage] = useState("");
  const [backupForm, setBackupForm] = useState({ label: "manual backup", notes: "" });
  const [drForm, setDrForm] = useState({ test_name: "", result: "passed", rto_minutes: 15, notes: "" });
  const [tick, setTick] = useState(0);

  const load = useCallback(() => {
    setStatusError("");
    api("/recovery/status").then(setStatus).catch((err) => setStatusError(err.message));
    api<{ items: BackupRecord[] }>("/recovery/backups").then((data) => setBackups(data.items)).catch(() => undefined);
    api<{ items: DrTestRecord[] }>("/recovery/dr-tests").then((data) => setDrTests(data.items)).catch(() => undefined);
  }, []);

  useEffect(() => {
    load();
  }, [load, tick]);

  const refresh = () => setTick((value) => value + 1);

  const runBackup = async (event: React.FormEvent) => {
    event.preventDefault();
    setMessage("");
    try {
      const record = await api<BackupRecord>("/recovery/backups", { method: "POST", body: backupForm });
      setMessage(
        record.status === "completed"
          ? `Backup ${record.filename} completed (${record.size_bytes} bytes).`
          : `Backup recorded as ${record.status}: ${record.notes}`
      );
      refresh();
    } catch (err: any) {
      setMessage(err.message);
    }
  };

  const restoreTest = async (backupId: string) => {
    setMessage("");
    try {
      const record = await api<BackupRecord>(`/recovery/backups/${backupId}/restore-test`, { method: "POST" });
      setMessage(record.restore_result);
      refresh();
    } catch (err: any) {
      setMessage(err.message);
    }
  };

  const addDrTest = async (event: React.FormEvent) => {
    event.preventDefault();
    setMessage("");
    try {
      await api("/recovery/dr-tests", { method: "POST", body: { ...drForm, rto_minutes: Number(drForm.rto_minutes) } });
      setDrForm({ ...drForm, test_name: "", notes: "" });
      refresh();
    } catch (err: any) {
      setMessage(err.message);
    }
  };

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Recovery readiness</h1>
          <p>
            Backup health, restore verification, disaster-recovery test records and live system
            health. Automatic backups work on the SQLite development database; PostgreSQL
            deployments must use their own dump process (the platform reports this honestly).
          </p>
        </div>
        <button className="btn btn-ghost btn-sm" onClick={refresh}>Refresh</button>
      </div>

      {statusError && <ErrorBox message={statusError} onRetry={refresh} />}
      {!status && !statusError && <Spinner label="Loading recovery status…" />}
      {message && <div className="error-box">{message}</div>}

      {status && (
        <>
          <div className="grid grid-4">
            <div className="stat-card tone-neutral">
              <span className="stat-label">Backup health</span>
              <span className="stat-value" style={{ fontSize: 20 }}><Badge value={status.backup_health} /></span>
              <span className="stat-hint">{status.backups_completed} of {status.backups_total} backups completed</span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Last backup</span>
              <span className="stat-value" style={{ fontSize: 18 }}>
                {status.last_backup ? `${status.last_backup.age_hours} h ago` : "none"}
              </span>
              <span className="stat-hint">{status.last_backup?.label ?? "Create a backup below"}</span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Last restore test</span>
              <span className="stat-value" style={{ fontSize: 18 }}>
                {status.last_restore_test ? new Date(status.last_restore_test.tested_at).toLocaleDateString() : "not tested"}
              </span>
              <span className="stat-hint">{status.last_restore_test?.result ?? "Run a restore test on a backup"}</span>
            </div>
            <div className="stat-card">
              <span className="stat-label">DR tests passed</span>
              <span className="stat-value">{status.dr_tests_passed} / {status.dr_tests_total}</span>
              <span className="stat-hint">RTO target {status.rto_target_hours} h · RPO target {status.rpo_target_hours} h</span>
            </div>
          </div>

          <Card title="System health">
            <div className="kv-grid">
              <div><span>Status</span><strong><Badge value={status.health.status} /></strong></div>
              <div><span>Database</span><strong>{status.health.database}</strong></div>
              <div><span>Database reachable</span><strong>{String(status.health.database_reachable)}</strong></div>
              <div><span>Disk free</span><strong>{status.health.disk_free_mb ?? "unknown"} MB</strong></div>
              <div><span>Version</span><strong>{status.health.version}</strong></div>
              <div><span>Environment</span><strong>{status.health.environment}</strong></div>
            </div>
          </Card>

          <div className="grid grid-2">
            <Card title="Backups">
              {backups.length === 0 ? (
                <Empty text="No backups recorded." />
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Label</th>
                        <th>Status</th>
                        <th className="num">Size</th>
                        <th>Started</th>
                        <th>Restore test</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {backups.map((backup) => (
                        <tr key={backup.id}>
                          <td>{backup.label}</td>
                          <td><Badge value={backup.status} /></td>
                          <td className="num">{backup.size_bytes.toLocaleString()}</td>
                          <td className="small nowrap">{formatTime(backup.started_at)}</td>
                          <td className="small">{backup.restore_result || "not tested"}</td>
                          <td>
                            {admin && backup.status === "completed" && (
                              <button className="btn btn-ghost btn-sm" onClick={() => restoreTest(backup.id)}>
                                Restore test
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              <h4>Create backup (admin)</h4>
              {!admin && <p className="small muted">Creating backups needs the admin role.</p>}
              <form className="form-grid" onSubmit={runBackup}>
                <label className="field">
                  Label
                  <input value={backupForm.label} onChange={(e) => setBackupForm({ ...backupForm, label: e.target.value })} disabled={!admin} required />
                </label>
                <label className="field">
                  Notes
                  <input value={backupForm.notes} onChange={(e) => setBackupForm({ ...backupForm, notes: e.target.value })} disabled={!admin} />
                </label>
                <button className="btn btn-primary" type="submit" disabled={!admin}>Run backup</button>
              </form>
            </Card>

            <Card title="Disaster recovery tests">
              {drTests.length === 0 ? (
                <Empty text="No DR test records yet." />
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Test</th>
                        <th>Result</th>
                        <th className="num">RTO (min)</th>
                        <th>By</th>
                        <th>When</th>
                      </tr>
                    </thead>
                    <tbody>
                      {drTests.map((test) => (
                        <tr key={test.id}>
                          <td>{test.test_name}</td>
                          <td><Badge value={test.result} /></td>
                          <td className="num">{test.rto_minutes}</td>
                          <td className="small">{test.performed_by}</td>
                          <td className="small nowrap">{formatTime(test.performed_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              <h4>Record a DR test (admin)</h4>
              {!admin && <p className="small muted">Recording DR tests needs the admin role.</p>}
              <form className="form-grid" onSubmit={addDrTest}>
                <label className="field">
                  Test name
                  <input value={drForm.test_name} onChange={(e) => setDrForm({ ...drForm, test_name: e.target.value })} disabled={!admin} required />
                </label>
                <label className="field">
                  Result
                  <select value={drForm.result} onChange={(e) => setDrForm({ ...drForm, result: e.target.value })} disabled={!admin}>
                    <option value="passed">passed</option>
                    <option value="failed">failed</option>
                  </select>
                </label>
                <label className="field">
                  RTO minutes
                  <input type="number" min="0" value={drForm.rto_minutes} onChange={(e) => setDrForm({ ...drForm, rto_minutes: Number(e.target.value) })} disabled={!admin} />
                </label>
                <label className="field">
                  Notes
                  <input value={drForm.notes} onChange={(e) => setDrForm({ ...drForm, notes: e.target.value })} disabled={!admin} />
                </label>
                <button className="btn btn-primary" type="submit" disabled={!admin}>Record test</button>
              </form>
            </Card>
          </div>
        </>
      )}
    </div>
  );
}
