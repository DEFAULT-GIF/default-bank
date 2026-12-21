import React, { useCallback, useEffect, useState } from "react";
import {
  Badge,
  Card,
  Empty,
  ErrorBox,
  EventDrawer,
  EventTable,
  Pagination,
  Spinner,
  formatTime,
} from "../components/ui";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";
import type { Indicator, Paged, SecurityEvent } from "../types";
import { ModuleDashboard } from "./ModuleDashboard";

const EMPTY_INDICATOR = {
  indicator_type: "ip",
  value: "",
  source: "manual",
  confidence: 0.7,
  description: "",
  tags: "",
};

export function Intelligence() {
  const { can } = useAuth();
  const writer = can("admin", "analyst");
  const [data, setData] = useState<Paged<Indicator> | null>(null);
  const [error, setError] = useState("");
  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState({ q: "", indicator_type: "", status: "active" });
  const [form, setForm] = useState(EMPTY_INDICATOR);
  const [formError, setFormError] = useState("");
  const [tick, setTick] = useState(0);
  const [entityId, setEntityId] = useState("");
  const [timeline, setTimeline] = useState<any | null>(null);
  const [timelineError, setTimelineError] = useState("");
  const [selected, setSelected] = useState<string | null>(null);

  const loadIndicators = useCallback(() => {
    setError("");
    api<Paged<Indicator>>("/intelligence/indicators", {
      query: { q: filters.q, indicator_type: filters.indicator_type, status: filters.status, page, page_size: 15 },
    })
      .then(setData)
      .catch((err) => setError(err.message));
  }, [filters, page]);

  useEffect(() => {
    loadIndicators();
  }, [loadIndicators, tick]);

  const addIndicator = async (event: React.FormEvent) => {
    event.preventDefault();
    setFormError("");
    try {
      await api("/intelligence/indicators", {
        method: "POST",
        body: {
          indicator_type: form.indicator_type,
          value: form.value,
          source: form.source,
          confidence: Number(form.confidence),
          description: form.description,
          tags: form.tags.split(",").map((tag) => tag.trim()).filter(Boolean),
        },
      });
      setForm({ ...EMPTY_INDICATOR, indicator_type: form.indicator_type });
      setTick((value) => value + 1);
    } catch (err: any) {
      setFormError(err.message);
    }
  };

  const retire = async (id: string) => {
    try {
      await api(`/intelligence/indicators/${id}`, { method: "DELETE" });
      setTick((value) => value + 1);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const loadTimeline = async (event: React.FormEvent) => {
    event.preventDefault();
    setTimelineError("");
    setTimeline(null);
    try {
      setTimeline(await api(`/intelligence/entities/${encodeURIComponent(entityId)}/timeline`));
    } catch (err: any) {
      setTimelineError(err.message);
    }
  };

  return (
    <ModuleDashboard
      module="intelligence"
      title="Threat intelligence"
      description="Indicator management and cross-module correlation. When one entity appears in several modules within the correlation window, the engine creates an INTL-CORR event and links it to the incident."
    >
      <Card title="Threat indicators" subtitle="Active IPs and domains are matched by the network rules (NW-003).">
        <div className="filters">
          <label className="field">
            Search
            <input
              placeholder="Value or description…"
              value={filters.q}
              onChange={(e) => { setPage(1); setFilters({ ...filters, q: e.target.value }); }}
            />
          </label>
          <label className="field">
            Type
            <select value={filters.indicator_type} onChange={(e) => { setPage(1); setFilters({ ...filters, indicator_type: e.target.value }); }}>
              <option value="">All types</option>
              {["domain", "url", "ip", "hash", "email", "other"].map((item) => (
                <option key={item} value={item}>{item}</option>
              ))}
            </select>
          </label>
          <label className="field">
            Status
            <select value={filters.status} onChange={(e) => { setPage(1); setFilters({ ...filters, status: e.target.value }); }}>
              <option value="">All</option>
              <option value="active">active</option>
              <option value="retired">retired</option>
            </select>
          </label>
        </div>

        {error && <ErrorBox message={error} onRetry={loadIndicators} />}
        {!data && !error && <Spinner label="Loading indicators…" />}
        {data && data.items.length === 0 && <Empty text="No indicators match the filter." />}
        {data && data.items.length > 0 && (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>Value</th>
                    <th>Source</th>
                    <th className="num">Confidence</th>
                    <th>Description</th>
                    <th>Status</th>
                    <th>Created</th>
                    {writer && <th />}
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((indicator) => (
                    <tr key={indicator.id}>
                      <td>{indicator.indicator_type}</td>
                      <td className="mono small">{indicator.value}</td>
                      <td>{indicator.source}</td>
                      <td className="num">{(indicator.confidence * 100).toFixed(0)}%</td>
                      <td className="small">{indicator.description || "—"}</td>
                      <td><Badge value={indicator.status} /></td>
                      <td className="small nowrap">{formatTime(indicator.created_at)}</td>
                      {writer && (
                        <td>
                          {indicator.status === "active" && (
                            <button className="btn btn-ghost btn-sm" onClick={() => retire(indicator.id)}>
                              Retire
                            </button>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination page={data.page} pages={data.pages} onPage={setPage} />
          </>
        )}

        <h4>Add indicator</h4>
        {!writer && <p className="small muted">Adding indicators needs the analyst or admin role.</p>}
        {formError && <ErrorBox message={formError} />}
        <form className="form-grid" onSubmit={addIndicator}>
          <label className="field">
            Type
            <select value={form.indicator_type} onChange={(e) => setForm({ ...form, indicator_type: e.target.value })} disabled={!writer}>
              {["domain", "url", "ip", "hash", "email", "other"].map((item) => (
                <option key={item} value={item}>{item}</option>
              ))}
            </select>
          </label>
          <label className="field">
            Value
            <input value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} disabled={!writer} required />
          </label>
          <label className="field">
            Source
            <input value={form.source} onChange={(e) => setForm({ ...form, source: e.target.value })} disabled={!writer} />
          </label>
          <label className="field">
            Confidence (0–1)
            <input type="number" min="0" max="1" step="0.05" value={form.confidence} onChange={(e) => setForm({ ...form, confidence: Number(e.target.value) })} disabled={!writer} />
          </label>
          <label className="field">
            Tags (comma separated)
            <input value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} disabled={!writer} />
          </label>
          <label className="field full">
            Description
            <input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} disabled={!writer} />
          </label>
          <button className="btn btn-primary" type="submit" disabled={!writer}>
            Add indicator
          </button>
        </form>
      </Card>

      <Card title="Entity timeline" subtitle="Show every stored event for one synthetic entity across all modules.">
        <form className="form-grid" onSubmit={loadTimeline}>
          <label className="field">
            Entity ID
            <input placeholder="user:acct-1001 or acct:sim-1" value={entityId} onChange={(e) => setEntityId(e.target.value)} required />
          </label>
          <button className="btn btn-primary" type="submit">Load timeline</button>
        </form>
        {timelineError && <div style={{ marginTop: 10 }}><ErrorBox message={timelineError} /></div>}
        {timeline && (
          <div style={{ marginTop: 12 }}>
            <div className="row gap wrap" style={{ marginBottom: 8 }}>
              <strong className="mono">{timeline.entity_id}</strong>
              <span className="muted small">{timeline.event_count} events</span>
              <div className="chip-row">
                {timeline.modules.map((item: string) => (
                  <Badge key={item} value={item} />
                ))}
              </div>
            </div>
            <EventTable events={timeline.events as SecurityEvent[]} onSelect={setSelected} />
          </div>
        )}
      </Card>

      <EventDrawer eventId={selected} onClose={() => setSelected(null)} />
    </ModuleDashboard>
  );
}
