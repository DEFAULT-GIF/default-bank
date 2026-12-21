import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Badge, Card, Empty, ErrorBox, Pagination, Spinner, formatTime } from "../components/ui";
import { api } from "../services/api";
import type { Incident, Paged } from "../types";

export function Incidents() {
  const [data, setData] = useState<Paged<Incident> | null>(null);
  const [error, setError] = useState("");
  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState({ status: "", severity: "", q: "" });

  const load = useCallback(() => {
    setError("");
    api<Paged<Incident>>("/incidents", {
      query: { status: filters.status, severity: filters.severity, q: filters.q, page, page_size: 15 },
    })
      .then(setData)
      .catch((err) => setError(err.message));
  }, [filters, page]);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Incident management</h1>
          <p>
            Incidents open automatically for events with a risk score of 70 or higher. Select an
            incident to review evidence, recommendations, analyst assignment and approval-gated
            response actions.
          </p>
        </div>
        <button className="btn btn-ghost btn-sm" onClick={load}>Refresh</button>
      </div>

      <Card>
        <div className="filters">
          <label className="field">
            Search
            <input placeholder="Number, title, entity…" value={filters.q} onChange={(e) => { setPage(1); setFilters({ ...filters, q: e.target.value }); }} />
          </label>
          <label className="field">
            Status
            <select value={filters.status} onChange={(e) => { setPage(1); setFilters({ ...filters, status: e.target.value }); }}>
              <option value="">All statuses</option>
              {["open", "triaged", "investigating", "contained", "resolved", "closed"].map((item) => (
                <option key={item} value={item}>{item}</option>
              ))}
            </select>
          </label>
          <label className="field">
            Severity
            <select value={filters.severity} onChange={(e) => { setPage(1); setFilters({ ...filters, severity: e.target.value }); }}>
              <option value="">All severities</option>
              {["low", "medium", "high", "critical"].map((item) => (
                <option key={item} value={item}>{item}</option>
              ))}
            </select>
          </label>
        </div>
        {error && <ErrorBox message={error} onRetry={load} />}
        {!data && !error && <Spinner label="Loading incidents…" />}
        {data && data.items.length === 0 && <Empty text="No incidents match the current filters." />}
        {data && data.items.length > 0 && (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Number</th>
                    <th>Title</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Classification</th>
                    <th>Entity</th>
                    <th>Assigned</th>
                    <th className="num">Risk</th>
                    <th>Actions</th>
                    <th>Updated</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((incident) => {
                    const pending = (incident.actions ?? []).filter((action) => action.status === "pending_approval").length;
                    return (
                      <tr key={incident.id}>
                        <td>
                          <Link className="mono" to={`/incidents/${incident.id}`}>{incident.incident_number}</Link>
                        </td>
                        <td className="title-cell">{incident.title}</td>
                        <td><Badge value={incident.severity} /></td>
                        <td><Badge value={incident.status} /></td>
                        <td>{incident.classification.replace(/_/g, " ")}</td>
                        <td className="mono small">{incident.entity_id || "—"}</td>
                        <td className="small">{incident.assigned_to ?? "unassigned"}</td>
                        <td className="num">{incident.risk_score.toFixed(1)}</td>
                        <td className="small">{pending > 0 ? `${pending} awaiting approval` : (incident.actions ?? []).length}</td>
                        <td className="small nowrap">{formatTime(incident.updated_at)}</td>
                      </tr>
                    );
                  })}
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
