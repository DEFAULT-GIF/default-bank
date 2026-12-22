import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Badge,
  Bars,
  Card,
  CountBars,
  Empty,
  ErrorBox,
  EventDrawer,
  EventTable,
  formatTime,
  Spinner,
  StatCard,
} from "../components/ui";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";
import type { SecurityEvent } from "../types";

export function Overview() {
  const { user } = useAuth();
  const [data, setData] = useState<any | null>(null);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<string | null>(null);

  const load = useCallback(() => {
    setError("");
    api("/dashboard/overview")
      .then(setData)
      .catch((err) => setError(err.message));
  }, []);

  useEffect(() => {
    load();
    const timer = setInterval(load, 20000);
    return () => clearInterval(timer);
  }, [load]);

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Executive overview</h1>
          <p>
            Consolidated posture across all twelve defensive modules. Every number comes from the
            live backend database. Synthetic demonstration events are labeled and counted
            separately from real telemetry.
          </p>
        </div>
        <button className="btn btn-ghost btn-sm" onClick={load}>
          Refresh
        </button>
      </div>

      {error && <ErrorBox message={error} onRetry={load} />}
      {!data && !error && <Spinner label="Loading overview…" />}

      {data && (
        <>
          <div className="hero-card">
            <div className="hero-eyebrow">Security operations console</div>
            <div className="hero-title">
              Hello, {user?.full_name || user?.email?.split("@")[0] || "analyst"}
            </div>
            <div className="hero-value">{data.total_events.toLocaleString()}</div>
            <div className="hero-caption muted small">
              events monitored across 12 defensive modules
            </div>
            <div className="hero-row">
              <span className="hero-chip accent">{data.open_incidents} open incidents</span>
              <span className="hero-chip">{data.flagged_events} flagged</span>
              <span className="hero-chip">{data.real_events} real events</span>
            </div>
          </div>

          <div className="grid grid-5">
            <StatCard label="Total events" value={data.total_events.toLocaleString()} hint={`${data.events_last_24h} in the last 24h`} />
            <StatCard label="Flagged events" value={data.flagged_events.toLocaleString()} hint="Risk score of 50 or higher" tone="high" />
            <StatCard label="Open incidents" value={data.open_incidents} hint={`${data.critical_incidents} critical`} tone={data.critical_incidents ? "critical" : "medium"} />
            <StatCard label="Average risk score" value={data.avg_risk_score} hint="Across scored events" tone="neutral" />
            <StatCard
              label="Event origin"
              value={`${data.real_events} real`}
              hint={`${data.synthetic_events} synthetic demo events`}
            />
          </div>

          <div className="grid grid-2">
            <Card title="Event volume — last 24 hours" subtitle="Hourly buckets from stored events">
              <Bars data={data.timeline} />
              <div className="row between small muted" style={{ marginTop: 6 }}>
                <span>24h ago</span>
                <span>{formatTime(data.generated_at)}</span>
                <span>Now</span>
              </div>
            </Card>
            <Card title="Severity distribution">
              <CountBars data={data.by_severity} />
              <h4>Risk levels (assessments)</h4>
              <CountBars data={data.risk_distribution} />
            </Card>
          </div>

          <div className="grid grid-2">
            <Card title="Events by module">
              <CountBars data={data.by_module} />
            </Card>
            <Card title="Highest risk entities">
              {data.top_entities.length === 0 ? (
                <Empty text="No scored events yet. Run a simulation scenario from Administration." />
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Entity</th>
                        <th className="num">Max risk</th>
                        <th className="num">Events</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.top_entities.map((item: any) => (
                        <tr key={item.entity_id}>
                          <td className="mono small">{item.entity_id}</td>
                          <td className="num">{item.max_risk.toFixed(1)}</td>
                          <td className="num">{item.events}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>
          </div>

          <Card title="Latest security events" subtitle="Click a row to open the full detection explanation">
            <EventTable events={data.latest_events as SecurityEvent[]} onSelect={setSelected} />
          </Card>

          <Card title="Latest incidents" actions={<Link className="btn btn-ghost btn-sm" to="/incidents">All incidents</Link>}>
            {data.latest_incidents.length === 0 ? (
              <Empty text="No incidents have been opened yet." />
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Number</th>
                      <th>Title</th>
                      <th>Severity</th>
                      <th>Status</th>
                      <th>Classification</th>
                      <th className="num">Risk</th>
                      <th>Updated</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.latest_incidents.map((incident: any) => (
                      <tr key={incident.id}>
                        <td>
                          <Link className="mono" to={`/incidents/${incident.id}`}>
                            {incident.incident_number}
                          </Link>
                        </td>
                        <td>{incident.title}</td>
                        <td><Badge value={incident.severity} /></td>
                        <td><Badge value={incident.status} /></td>
                        <td>{incident.classification.replace(/_/g, " ")}</td>
                        <td className="num">{incident.risk_score.toFixed(1)}</td>
                        <td className="nowrap small">{formatTime(incident.updated_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </>
      )}

      <EventDrawer eventId={selected} onClose={() => setSelected(null)} onChanged={load} />
    </div>
  );
}
