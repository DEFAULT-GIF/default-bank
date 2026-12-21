import React, { useCallback, useEffect, useState } from "react";
import {
  Bars,
  Card,
  CountBars,
  ErrorBox,
  EventDrawer,
  EventTable,
  Pagination,
  Spinner,
  StatCard,
} from "../components/ui";
import { api } from "../services/api";
import { rangeStart, type TimeRange } from "../services/time";
import type { ModuleSummary, Paged, SecurityEvent } from "../types";

export function ModuleDashboard({
  module,
  title,
  description,
  children,
}: {
  module: string;
  title: string;
  description: string;
  children?: React.ReactNode;
}) {
  const [summary, setSummary] = useState<ModuleSummary | null>(null);
  const [summaryError, setSummaryError] = useState("");
  const [events, setEvents] = useState<Paged<SecurityEvent> | null>(null);
  const [eventsError, setEventsError] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState({ q: "", severity: "", range: "7d" as TimeRange });
  const [tick, setTick] = useState(0);

  const loadSummary = useCallback(() => {
    setSummaryError("");
    api<ModuleSummary>(`/modules/${module}/summary`)
      .then(setSummary)
      .catch((err) => setSummaryError(err.message));
  }, [module]);

  const loadEvents = useCallback(() => {
    setEventsError("");
    api<Paged<SecurityEvent>>("/events", {
      query: {
        module,
        q: filters.q,
        severity: filters.severity,
        start: rangeStart(filters.range),
        page,
        page_size: 15,
      },
    })
      .then(setEvents)
      .catch((err) => setEventsError(err.message));
  }, [module, filters, page]);

  useEffect(() => {
    loadSummary();
  }, [loadSummary, tick]);

  useEffect(() => {
    loadEvents();
  }, [loadEvents, tick]);

  const refresh = () => setTick((value) => value + 1);

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>{title}</h1>
          <p>{description}</p>
        </div>
        <button className="btn btn-ghost btn-sm" onClick={refresh}>
          Refresh
        </button>
      </div>

      {children}

      {summaryError && <ErrorBox message={summaryError} onRetry={loadSummary} />}
      {!summary && !summaryError && <Spinner label="Loading module summary…" />}

      {summary && (
        <>
          <div className="grid grid-5">
            <StatCard label="Events" value={summary.total.toLocaleString()} hint={`${summary.last_24h} in the last 24h`} />
            <StatCard label="Flagged" value={summary.flagged} hint="Risk score 50 or higher" tone="high" />
            <StatCard label="Average risk" value={summary.avg_risk_score} hint="Scored events only" />
            <StatCard label="Synthetic" value={summary.synthetic} hint={`${summary.real} real events`} />
            <StatCard
              label="Last event"
              value={
                summary.latest_events[0]
                  ? new Date(summary.latest_events[0].timestamp).toLocaleTimeString()
                  : "—"
              }
              hint={summary.latest_events[0]?.title ?? "No events yet"}
            />
          </div>

          <div className="grid grid-2">
            <Card title="Event volume — last 24 hours">
              <Bars data={summary.timeline} />
            </Card>
            <Card title="Severity distribution">
              <CountBars data={summary.by_severity} />
            </Card>
          </div>

          <div className="grid grid-2">
            <Card title="Event categories">
              <CountBars data={summary.by_category} />
            </Card>
            <Card title="Top triggered rules">
              {summary.top_rules.length === 0 ? (
                <div className="empty">No detection rule has fired for this module yet.</div>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Rule</th>
                        <th className="num">Hits</th>
                        <th className="num">Max risk</th>
                      </tr>
                    </thead>
                    <tbody>
                      {summary.top_rules.map((rule) => (
                        <tr key={rule.rule_id}>
                          <td className="mono">{rule.rule_id}</td>
                          <td className="num">{rule.count}</td>
                          <td className="num">{rule.max_risk.toFixed(1)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>
          </div>
        </>
      )}

      <Card title={`${title} events`}>
        <div className="filters">
          <label className="field">
            Search
            <input
              placeholder="Title, entity, rule…"
              value={filters.q}
              onChange={(e) => {
                setPage(1);
                setFilters((current) => ({ ...current, q: e.target.value }));
              }}
            />
          </label>
          <label className="field">
            Severity
            <select
              value={filters.severity}
              onChange={(e) => {
                setPage(1);
                setFilters((current) => ({ ...current, severity: e.target.value }));
              }}
            >
              <option value="">All severities</option>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
          </label>
          <label className="field">
            Time range
            <select
              value={filters.range}
              onChange={(e) => {
                setPage(1);
                setFilters((current) => ({ ...current, range: e.target.value as TimeRange }));
              }}
            >
              <option value="1h">Last hour</option>
              <option value="24h">Last 24 hours</option>
              <option value="7d">Last 7 days</option>
              <option value="all">All time</option>
            </select>
          </label>
        </div>
        {eventsError && <ErrorBox message={eventsError} onRetry={loadEvents} />}
        {!events && !eventsError && <Spinner label="Loading events…" />}
        {events && (
          <>
            <EventTable events={events.items} onSelect={setSelected} />
            <Pagination page={events.page} pages={events.pages} onPage={setPage} />
          </>
        )}
      </Card>

      <EventDrawer eventId={selected} onClose={() => setSelected(null)} onChanged={refresh} />
    </div>
  );
}
