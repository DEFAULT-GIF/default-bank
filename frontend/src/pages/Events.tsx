import { useCallback, useEffect, useState } from "react";
import {
  Card,
  ErrorBox,
  EventDrawer,
  EventTable,
  Pagination,
  Spinner,
} from "../components/ui";
import { api } from "../services/api";
import { rangeStart, type TimeRange } from "../services/time";
import type { Paged, SecurityEvent } from "../types";

const MODULES = [
  "",
  "identity",
  "phishing",
  "transaction",
  "integrity",
  "api_security",
  "network",
  "endpoint",
  "intelligence",
  "recovery",
];

export function Events() {
  const [data, setData] = useState<Paged<SecurityEvent> | null>(null);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState({
    module: "",
    severity: "",
    status: "",
    synthetic: "",
    q: "",
    range: "24h" as TimeRange,
  });
  const [live, setLive] = useState(true);
  const [tick, setTick] = useState(0);

  const load = useCallback(() => {
    setError("");
    api<Paged<SecurityEvent>>("/events", {
      query: {
        module: filters.module,
        severity: filters.severity,
        investigation_status: undefined,
        status: filters.status,
        synthetic: filters.synthetic,
        q: filters.q,
        start: rangeStart(filters.range),
        page,
        page_size: 20,
      },
    })
      .then(setData)
      .catch((err) => setError(err.message));
  }, [filters, page]);

  useEffect(() => {
    load();
  }, [load, tick]);

  useEffect(() => {
    if (!live) return;
    const timer = setInterval(() => setTick((value) => value + 1), 15000);
    return () => clearInterval(timer);
  }, [live]);

  const update = (key: keyof typeof filters, value: string) => {
    setPage(1);
    setFilters((current) => ({ ...current, [key]: value }));
  };

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Live security event feed</h1>
          <p>
            Search and filter every normalized event in the pipeline. Rows marked "synthetic" come
            from controlled simulations; rows marked "real" come from platform activity such as
            sign-ins and administrative changes.
          </p>
        </div>
        <div className="row gap">
          <label className="checkbox-row" style={{ paddingBottom: 0 }}>
            <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} />
            Auto-refresh
          </label>
          <button className="btn btn-ghost btn-sm" onClick={() => setTick((value) => value + 1)}>
            Refresh
          </button>
        </div>
      </div>

      <Card>
        <div className="filters">
          <label className="field">
            Search
            <input
              placeholder="Title, entity, rule…"
              value={filters.q}
              onChange={(e) => update("q", e.target.value)}
            />
          </label>
          <label className="field">
            Module
            <select value={filters.module} onChange={(e) => update("module", e.target.value)}>
              {MODULES.map((item) => (
                <option key={item} value={item}>
                  {item === "" ? "All modules" : item.replace(/_/g, " ")}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Severity
            <select value={filters.severity} onChange={(e) => update("severity", e.target.value)}>
              <option value="">All severities</option>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
          </label>
          <label className="field">
            Investigation status
            <select value={filters.status} onChange={(e) => update("status", e.target.value)}>
              <option value="">All statuses</option>
              {["new", "triaging", "investigating", "escalated", "closed"].map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Origin
            <select value={filters.synthetic} onChange={(e) => update("synthetic", e.target.value)}>
              <option value="">Synthetic and real</option>
              <option value="true">Synthetic only</option>
              <option value="false">Real only</option>
            </select>
          </label>
          <label className="field">
            Time range
            <select value={filters.range} onChange={(e) => update("range", e.target.value)}>
              <option value="1h">Last hour</option>
              <option value="24h">Last 24 hours</option>
              <option value="7d">Last 7 days</option>
              <option value="all">All time</option>
            </select>
          </label>
        </div>

        {error && <ErrorBox message={error} onRetry={load} />}
        {!data && !error && <Spinner label="Loading events…" />}
        {data && (
          <>
            <p className="muted small">
              {data.total.toLocaleString()} events match the current filters.
            </p>
            <EventTable events={data.items} onSelect={setSelected} />
            <Pagination page={data.page} pages={data.pages} onPage={setPage} />
          </>
        )}
      </Card>

      <EventDrawer
        eventId={selected}
        onClose={() => setSelected(null)}
        onChanged={() => setTick((value) => value + 1)}
      />
    </div>
  );
}
