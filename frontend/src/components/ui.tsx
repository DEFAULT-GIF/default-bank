import React, { useCallback, useEffect, useState } from "react";
import { api } from "../services/api";
import { useAuth } from "../hooks/useAuth";
import type { Assessment, SecurityEvent, TimelineBucket } from "../types";

export function formatTime(value?: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

export function formatNumber(value?: number | null): string {
  if (value === undefined || value === null) return "—";
  return value.toLocaleString();
}

export type IconName = "home" | "events" | "risk" | "incidents" | "apps" | "menu" | "shield";

export function Icon({ name }: { name: IconName }) {
  const common = {
    width: 20,
    height: 20,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.8,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    "aria-hidden": true,
  };
  if (name === "home") {
    return (
      <svg {...common}>
        <path d="M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z" />
      </svg>
    );
  }
  if (name === "events") {
    return (
      <svg {...common}>
        <path d="M4 6h16M4 12h16M4 18h10" />
      </svg>
    );
  }
  if (name === "risk") {
    return (
      <svg {...common}>
        <path d="M4 20V10M10 20V4M16 20v-7M22 20H2" />
      </svg>
    );
  }
  if (name === "incidents") {
    return (
      <svg {...common}>
        <path d="M12 3 2.8 19a1 1 0 0 0 .9 1.5h16.6a1 1 0 0 0 .9-1.5z" />
        <path d="M12 9v5M12 17.2v.1" />
      </svg>
    );
  }
  if (name === "apps") {
    return (
      <svg {...common}>
        <rect x="3" y="3" width="7" height="7" rx="2" />
        <rect x="14" y="3" width="7" height="7" rx="2" />
        <rect x="3" y="14" width="7" height="7" rx="2" />
        <rect x="14" y="14" width="7" height="7" rx="2" />
      </svg>
    );
  }
  if (name === "shield") {
    return (
      <svg {...common}>
        <path d="M12 3 4.5 6v6c0 4.4 3 7.6 7.5 9 4.5-1.4 7.5-4.6 7.5-9V6z" />
      </svg>
    );
  }
  return (
    <svg {...common}>
      <path d="M4 7h16M4 12h16M4 17h16" />
    </svg>
  );
}

export function Card({
  title,
  subtitle,
  actions,
  children,
  className,
}: {
  title?: string;
  subtitle?: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section className={`card ${className ?? ""}`}>
      {(title || actions) && (
        <header className="card-head">
          <div>
            {title && <h3>{title}</h3>}
            {subtitle && <p className="muted small">{subtitle}</p>}
          </div>
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      <div className="card-body">{children}</div>
    </section>
  );
}

export function StatCard({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: React.ReactNode;
  hint?: string;
  tone?: "low" | "medium" | "high" | "critical" | "neutral";
}) {
  return (
    <div className={`stat-card tone-${tone ?? "neutral"}`}>
      <span className="stat-label">{label}</span>
      <span className="stat-value">{value}</span>
      {hint && <span className="stat-hint">{hint}</span>}
    </div>
  );
}

export function Badge({ value, title }: { value: string; title?: string }) {
  const safe = String(value ?? "").toLowerCase().replace(/[^a-z0-9_]/g, "_");
  return (
    <span className={`badge badge-${safe}`} title={title}>
      {String(value ?? "").replace(/_/g, " ")}
    </span>
  );
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="spinner-row">
      <span className="spinner" />
      {label && <span className="muted">{label}</span>}
    </div>
  );
}

export function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="error-box" role="alert">
      <span>{message}</span>
      {onRetry && (
        <button className="btn btn-ghost btn-sm" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function Empty({ text }: { text: string }) {
  return <div className="empty">{text}</div>;
}

export function Pagination({
  page,
  pages,
  onPage,
}: {
  page: number;
  pages: number;
  onPage: (page: number) => void;
}) {
  if (pages <= 1) return null;
  return (
    <div className="pagination">
      <button className="btn btn-ghost btn-sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>
        ← Previous
      </button>
      <span className="muted small">
        Page {page} of {pages}
      </span>
      <button className="btn btn-ghost btn-sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>
        Next →
      </button>
    </div>
  );
}

export function Bars({
  data,
  tone = "accent",
  height = 90,
}: {
  data: TimelineBucket[];
  tone?: string;
  height?: number;
}) {
  const max = Math.max(1, ...data.map((item) => item.count));
  return (
    <div className="bars" style={{ height }}>
      {data.map((item) => (
        <div
          key={item.hour}
          className={`bar bar-${tone}`}
          style={{ height: `${Math.max(3, (item.count / max) * 100)}%` }}
          title={`${item.hour}: ${item.count} events`}
        />
      ))}
    </div>
  );
}

export function CountBars({
  data,
  labelMap,
}: {
  data: Record<string, number>;
  labelMap?: Record<string, string>;
}) {
  const entries = Object.entries(data).sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...entries.map(([, value]) => value));
  if (entries.length === 0) return <Empty text="No data yet." />;
  return (
    <div className="count-bars">
      {entries.map(([key, value]) => (
        <div className="count-bar-row" key={key}>
          <span className="count-bar-label">{labelMap?.[key] ?? key.replace(/_/g, " ")}</span>
          <div className="count-bar-track">
            <div className="count-bar-fill" style={{ width: `${(value / max) * 100}%` }} />
          </div>
          <span className="count-bar-value">{value}</span>
        </div>
      ))}
    </div>
  );
}

export function EventTable({
  events,
  onSelect,
}: {
  events: SecurityEvent[];
  onSelect?: (eventId: string) => void;
}) {
  if (events.length === 0) return <Empty text="No events match the current filters." />;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Severity</th>
            <th>Module</th>
            <th>Title</th>
            <th>Entity</th>
            <th>Rule</th>
            <th className="num">Risk</th>
            <th>Source</th>
          </tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr
              key={event.id}
              className={onSelect ? "clickable" : ""}
              onClick={onSelect ? () => onSelect(event.id) : undefined}
            >
              <td className="nowrap">{formatTime(event.timestamp)}</td>
              <td>
                <Badge value={event.severity} />
              </td>
              <td>{event.source_module}</td>
              <td className="title-cell">{event.title}</td>
              <td className="mono small">{event.entity_id}</td>
              <td className="mono small">{event.rule_id ?? "—"}</td>
              <td className="num">{event.risk_score ? event.risk_score.toFixed(1) : "0"}</td>
              <td>
                <Badge value={event.is_synthetic ? "synthetic" : "real"} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function EventDrawer({
  eventId,
  onClose,
  onChanged,
}: {
  eventId: string | null;
  onClose: () => void;
  onChanged?: () => void;
}) {
  const { can } = useAuth();
  const [data, setData] = useState<{ event: SecurityEvent; assessment: Assessment | null; incidents: any[] } | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    if (!eventId) return;
    setError("");
    api(`/events/${eventId}`)
      .then(setData)
      .catch((err) => setError(err.message));
  }, [eventId]);

  useEffect(() => {
    setData(null);
    setNote("");
    load();
  }, [load]);

  if (!eventId) return null;

  const changeStatus = async (status: string) => {
    setBusy(true);
    try {
      await api(`/events/${eventId}/status`, { method: "PATCH", body: { investigation_status: status } });
      load();
      onChanged?.();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const sendFeedback = async (isFalsePositive: boolean) => {
    if (!data?.assessment) return;
    setBusy(true);
    try {
      await api(`/risk/assessments/${data.assessment.id}/feedback`, {
        method: "POST",
        body: { is_false_positive: isFalsePositive, note },
      });
      load();
      onChanged?.();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const event = data?.event;
  const assessment = data?.assessment;

  return (
    <div className="drawer-overlay" onClick={onClose}>
      <aside className="drawer" onClick={(e) => e.stopPropagation()}>
        <header className="drawer-head">
          <div>
            <h2>Event details</h2>
            <p className="muted small mono">{eventId}</p>
          </div>
          <button className="btn btn-ghost btn-sm" onClick={onClose}>
            Close ✕
          </button>
        </header>
        <div className="drawer-body">
          {error && <ErrorBox message={error} onRetry={load} />}
          {!data && !error && <Spinner label="Loading event…" />}
          {event && (
            <>
              <h3>{event.title}</h3>
              <p>{event.description || <span className="muted">No description.</span>}</p>
              <div className="kv-grid">
                <div><span>Timestamp</span><strong>{formatTime(event.timestamp)}</strong></div>
                <div><span>Module</span><strong>{event.source_module}</strong></div>
                <div><span>Category</span><strong>{event.category.replace(/_/g, " ")}</strong></div>
                <div><span>Severity</span><strong><Badge value={event.severity} /></strong></div>
                <div><span>Entity</span><strong className="mono">{event.entity_id}</strong></div>
                <div><span>Rule</span><strong className="mono">{event.rule_id ?? "—"}</strong></div>
                <div><span>Risk score</span><strong>{event.risk_score.toFixed(1)} / 100</strong></div>
                <div><span>Confidence</span><strong>{(event.confidence * 100).toFixed(0)}%</strong></div>
                <div><span>Status</span><strong><Badge value={event.investigation_status} /></strong></div>
                <div><span>Origin</span><strong><Badge value={event.is_synthetic ? "synthetic" : "real"} /></strong></div>
              </div>

              <h4>Detection factors</h4>
              {assessment && assessment.factors.length > 0 ? (
                <div className="factor-list">
                  {assessment.factors.map((factor) => (
                    <div className="factor" key={factor.rule_id}>
                      <div className="factor-head">
                        <span className="mono">{factor.rule_id}</span>
                        <strong>{factor.title}</strong>
                        <span className="muted small">
                          score {factor.score} · weight {factor.weight} · confidence{" "}
                          {(factor.confidence * 100).toFixed(0)}%
                        </span>
                      </div>
                      <p className="small">{factor.description}</p>
                      {factor.factors.map((item, index) => (
                        <div key={index} className="factor-detail small">
                          <span className="mono">+{item.weight}</span> {item.factor}: {item.detail}
                        </div>
                      ))}
                    </div>
                  ))}
                </div>
              ) : (
                <Empty text="No risk rule matched this event." />
              )}

              {data?.incidents && data.incidents.length > 0 && (
                <>
                  <h4>Linked incidents</h4>
                  <ul className="plain-list">
                    {data.incidents.map((incident: any) => (
                      <li key={incident.id}>
                        <a href={`/incidents/${incident.id}`}>
                          {incident.incident_number} — {incident.title}
                        </a>{" "}
                        <Badge value={incident.status} />
                      </li>
                    ))}
                  </ul>
                </>
              )}

              <h4>Metadata</h4>
              <pre className="code-block">{JSON.stringify(event.metadata, null, 2)}</pre>

              {can("admin", "analyst") && (
                <>
                  <h4>Investigation status</h4>
                  <div className="row gap">
                    <select
                      value={event.investigation_status}
                      disabled={busy}
                      onChange={(e) => changeStatus(e.target.value)}
                    >
                      {["new", "triaging", "investigating", "escalated", "closed"].map((status) => (
                        <option key={status} value={status}>
                          {status}
                        </option>
                      ))}
                    </select>
                  </div>
                  {assessment && (
                    <>
                      <h4>Analyst feedback on this assessment</h4>
                      {assessment.is_false_positive !== null && assessment.is_false_positive !== undefined && (
                        <p className="small muted">
                          Current label:{" "}
                          <Badge value={assessment.is_false_positive ? "false_positive" : "true_positive"} />{" "}
                          by {assessment.feedback_by}
                        </p>
                      )}
                      <input
                        placeholder="Feedback note (optional)"
                        value={note}
                        onChange={(e) => setNote(e.target.value)}
                      />
                      <div className="row gap wrap">
                        <button className="btn btn-danger btn-sm" disabled={busy} onClick={() => sendFeedback(true)}>
                          Mark false positive
                        </button>
                        <button className="btn btn-primary btn-sm" disabled={busy} onClick={() => sendFeedback(false)}>
                          Mark true positive
                        </button>
                      </div>
                    </>
                  )}
                </>
              )}
            </>
          )}
        </div>
      </aside>
    </div>
  );
}
