import React, { useCallback, useEffect, useState } from "react";
import { Badge, Card, Empty, ErrorBox, Spinner, formatTime } from "../components/ui";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";
import { ModuleDashboard } from "./ModuleDashboard";

export function Integrity() {
  const { can } = useAuth();
  const [status, setStatus] = useState<any | null>(null);
  const [error, setError] = useState("");
  const [paths, setPaths] = useState("");
  const [checkResult, setCheckResult] = useState<any | null>(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [tick, setTick] = useState(0);

  const load = useCallback(() => {
    setError("");
    api("/integrity/status")
      .then(setStatus)
      .catch((err) => setError(err.message));
  }, []);

  useEffect(() => {
    load();
  }, [load, tick]);

  const pathList = () => {
    const value = paths.trim();
    return value ? { paths: value.split(",").map((item) => item.trim()).filter(Boolean) } : {};
  };

  const runCheck = async () => {
    setBusy(true);
    setMessage("");
    try {
      setCheckResult(await api("/integrity/check", { method: "POST", body: pathList() }));
      setTick((value) => value + 1);
    } catch (err: any) {
      setMessage(err.message);
    } finally {
      setBusy(false);
    }
  };

  const buildBaseline = async () => {
    setBusy(true);
    setMessage("");
    try {
      const result = await api("/integrity/baselines", { method: "POST", body: pathList() });
      setMessage(`Baseline stored for ${result.items.length} file(s).`);
      setTick((value) => value + 1);
    } catch (err: any) {
      setMessage(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <ModuleDashboard
      module="integrity"
      title="Application integrity"
      description="File hashing against approved baselines, configuration change telemetry and dependency advisory reporting. The watcher only reads files inside the configured watch root."
    >
      <Card title="Integrity status" subtitle="Baselines live in the database. Checks create integrity events when hashes differ.">
        {error && <ErrorBox message={error} onRetry={load} />}
        {!status && !error && <Spinner label="Loading integrity status…" />}
        {status && (
          <>
            <div className="grid grid-3" style={{ marginBottom: 12 }}>
              <div className="stat-card"><span className="stat-label">Watched baselines</span><span className="stat-value">{status.baseline_count}</span></div>
              <div className="stat-card tone-medium"><span className="stat-label">Open findings</span><span className="stat-value">{status.open_findings}</span></div>
              <div className="stat-card tone-neutral">
                <span className="stat-label">Dependency audit</span>
                <span className="stat-value">{status.dependency_report.available ? "report found" : "not run"}</span>
                <span className="stat-hint">{status.dependency_report.note ?? `Source: ${status.dependency_report.source}`}</span>
              </div>
            </div>

            {status.baselines.length === 0 ? (
              <Empty text="No baseline yet. Admins can build one for the default watched files." />
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Path</th>
                      <th>SHA-256</th>
                      <th className="num">Size</th>
                      <th>Updated by</th>
                      <th>Updated</th>
                    </tr>
                  </thead>
                  <tbody>
                    {status.baselines.map((item: any) => (
                      <tr key={item.path}>
                        <td className="mono small">{item.path}</td>
                        <td className="mono small">{item.sha256.slice(0, 20)}…</td>
                        <td className="num">{item.size_bytes}</td>
                        <td>{item.updated_by ?? item.updated_by}</td>
                        <td className="small nowrap">{formatTime(item.updated_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {status.dependency_report.available && (
              <>
                <h4>Dependency vulnerabilities</h4>
                {(status.dependency_report.vulnerabilities ?? []).length === 0 ? (
                  <p className="small muted">The report lists no vulnerabilities.</p>
                ) : (
                  <pre className="code-block">{JSON.stringify(status.dependency_report.vulnerabilities, null, 2)}</pre>
                )}
              </>
            )}
          </>
        )}

        <h4>Run controls</h4>
        {message && <div className="error-box">{message}</div>}
        <div className="form-grid">
          <label className="field full">
            Paths (comma separated, relative to the watch root). Leave empty for the defaults.
            <input placeholder="requirements.txt, app/core/security.py" value={paths} onChange={(e) => setPaths(e.target.value)} />
          </label>
          <div className="row gap wrap">
            <button className="btn btn-primary" onClick={runCheck} disabled={busy || !can("admin", "analyst")}>
              Run integrity check
            </button>
            <button className="btn btn-ghost" onClick={buildBaseline} disabled={busy || !can("admin")}>
              Build / refresh baseline (admin)
            </button>
          </div>
        </div>
        {!can("admin", "analyst") && <p className="small muted">Running checks needs the analyst role; updating baselines needs the admin role.</p>}
        {checkResult && (
          <div className="result-box">
            <div className="row gap wrap" style={{ marginBottom: 6 }}>
              <Badge value={checkResult.changed ? "high" : "low"} />
              <strong>{checkResult.changed} of {checkResult.checked} watched files changed</strong>
            </div>
            <ul className="plain-list">
              {checkResult.findings.map((item: any) => (
                <li key={item.path}>
                  <span className="mono">{item.path}</span> — {item.status}
                </li>
              ))}
            </ul>
          </div>
        )}
      </Card>
    </ModuleDashboard>
  );
}
