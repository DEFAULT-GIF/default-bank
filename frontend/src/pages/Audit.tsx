import { useCallback, useEffect, useState } from "react";
import { Card, Empty, ErrorBox, Pagination, Spinner, formatTime } from "../components/ui";
import { useAuth } from "../hooks/useAuth";
import { api, downloadFile } from "../services/api";
import type { AuditEntry, Paged } from "../types";

export function Audit() {
  const { can } = useAuth();
  const allowed = can("admin", "auditor");
  const [data, setData] = useState<Paged<AuditEntry> | null>(null);
  const [error, setError] = useState("");
  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState({ q: "", action: "", actor: "" });
  const [verify, setVerify] = useState<any | null>(null);
  const [verifyError, setVerifyError] = useState("");
  const [exportError, setExportError] = useState("");

  const load = useCallback(() => {
    if (!allowed) return;
    setError("");
    api<Paged<AuditEntry>>("/audit", {
      query: { q: filters.q, action: filters.action, actor: filters.actor, page, page_size: 20 },
    })
      .then(setData)
      .catch((err) => setError(err.message));
  }, [allowed, filters, page]);

  useEffect(() => {
    load();
  }, [load]);

  const runVerify = async () => {
    setVerifyError("");
    try {
      setVerify(await api("/audit/verify"));
    } catch (err: any) {
      setVerifyError(err.message);
    }
  };

  const exportAudit = async (format: "csv" | "json") => {
    setExportError("");
    try {
      await downloadFile("/audit/export", { format }, `default-bank-audit.${format}`);
      load();
    } catch (err: any) {
      setExportError(err.message);
    }
  };

  if (!allowed) {
    return (
      <div className="stack">
        <div className="page-head">
          <div>
            <h1>Audit records</h1>
            <p>The audit trail is restricted to the auditor and admin roles.</p>
          </div>
        </div>
        <div className="error-box">Your role ({can("viewer") ? "viewer" : "current role"}) cannot read audit records.</div>
      </div>
    );
  }

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Audit records</h1>
          <p>
            Tamper-evident activity trail. Each entry stores the hash of the previous entry and its
            own SHA-256 hash over the full content, so any edit breaks the chain at that record.
          </p>
        </div>
        <div className="row gap wrap">
          <button className="btn btn-primary btn-sm" onClick={runVerify}>Verify chain</button>
          <button className="btn btn-ghost btn-sm" onClick={() => exportAudit("csv")}>Export CSV</button>
          <button className="btn btn-ghost btn-sm" onClick={() => exportAudit("json")}>Export JSON</button>
        </div>
      </div>

      {verifyError && <ErrorBox message={verifyError} />}
      {exportError && <ErrorBox message={exportError} />}
      {verify && (
        <div className={verify.valid ? "success-box" : "error-box"}>
          {verify.valid ? (
            <>Chain valid. {verify.entries} entries verified. Head hash: <span className="mono">{verify.head_hash}</span></>
          ) : (
            <>Chain INVALID at entry #{verify.broken_at}: {verify.reason}</>
          )}
        </div>
      )}

      <Card>
        <div className="filters">
          <label className="field">
            Search
            <input placeholder="Action, actor, resource…" value={filters.q} onChange={(e) => { setPage(1); setFilters({ ...filters, q: e.target.value }); }} />
          </label>
          <label className="field">
            Exact action
            <input placeholder="e.g. auth.login_success" value={filters.action} onChange={(e) => { setPage(1); setFilters({ ...filters, action: e.target.value }); }} />
          </label>
          <label className="field">
            Actor
            <input placeholder="email contains…" value={filters.actor} onChange={(e) => { setPage(1); setFilters({ ...filters, actor: e.target.value }); }} />
          </label>
        </div>

        {error && <ErrorBox message={error} onRetry={load} />}
        {!data && !error && <Spinner label="Loading audit records…" />}
        {data && data.items.length === 0 && <Empty text="No audit records match the filters." />}
        {data && data.items.length > 0 && (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Time</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Resource</th>
                    <th>IP</th>
                    <th>Entry hash</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((entry) => (
                    <tr key={entry.id}>
                      <td>{entry.id}</td>
                      <td className="small nowrap">{formatTime(entry.timestamp)}</td>
                      <td className="small">{entry.actor}<br /><span className="muted">{entry.actor_role}</span></td>
                      <td className="mono small">{entry.action}</td>
                      <td className="small">{entry.resource_type}{entry.resource_id ? ` / ${entry.resource_id.slice(0, 16)}` : ""}</td>
                      <td className="mono small">{entry.ip_address}</td>
                      <td className="mono small" title={`prev: ${entry.prev_hash}`}>{entry.entry_hash.slice(0, 14)}…</td>
                      <td className="small">
                        <details>
                          <summary>view</summary>
                          <pre className="code-block">{JSON.stringify(entry.details, null, 2)}</pre>
                        </details>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination page={data.page} pages={data.pages} onPage={setPage} />
          </>
        )}
      </Card>
    </div>
  );
}
