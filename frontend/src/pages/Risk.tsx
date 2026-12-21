import { useCallback, useEffect, useState } from "react";
import { Badge, Card, CountBars, Empty, ErrorBox, Pagination, Spinner, StatCard } from "../components/ui";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";
import type { Assessment, Paged } from "../types";

interface AssessmentRow {
  assessment: Assessment;
  event: any;
}

interface RuleRow {
  rule_id: string;
  module: string;
  title: string;
  description: string;
  weight: number;
  enabled: boolean;
}

export function Risk() {
  const { can } = useAuth();
  const [overview, setOverview] = useState<any | null>(null);
  const [error, setError] = useState("");
  const [rows, setRows] = useState<Paged<AssessmentRow> | null>(null);
  const [rowsError, setRowsError] = useState("");
  const [level, setLevel] = useState("");
  const [page, setPage] = useState(1);
  const [rules, setRules] = useState<RuleRow[]>([]);
  const [ruleError, setRuleError] = useState("");
  const [weights, setWeights] = useState<Record<string, string>>({});
  const [tick, setTick] = useState(0);

  const loadOverview = useCallback(() => {
    setError("");
    api("/risk/overview")
      .then(setOverview)
      .catch((err) => setError(err.message));
  }, []);

  const loadRows = useCallback(() => {
    setRowsError("");
    api<Paged<AssessmentRow>>("/risk/assessments", {
      query: { level, page, page_size: 15 },
    })
      .then(setRows)
      .catch((err) => setRowsError(err.message));
  }, [level, page]);

  const loadRules = useCallback(() => {
    setRuleError("");
    api<{ items: RuleRow[] }>("/risk/rules")
      .then((data) => {
        setRules(data.items);
        const map: Record<string, string> = {};
        for (const rule of data.items) {
          map[rule.rule_id] = String(rule.weight);
        }
        setWeights(map);
      })
      .catch((err) => setRuleError(err.message));
  }, []);

  useEffect(() => {
    loadOverview();
    loadRules();
  }, [loadOverview, loadRules, tick]);

  useEffect(() => {
    loadRows();
  }, [loadRows, tick]);

  const refresh = () => setTick((value) => value + 1);

  const sendFeedback = async (assessmentId: string, isFalsePositive: boolean) => {
    try {
      await api(`/risk/assessments/${assessmentId}/feedback`, {
        method: "POST",
        body: { is_false_positive: isFalsePositive, note: "" },
      });
      refresh();
    } catch (err: any) {
      setRowsError(err.message);
    }
  };

  const applyRule = async (rule: RuleRow, enabled?: boolean) => {
    setRuleError("");
    try {
      const weight = Number(weights[rule.rule_id]);
      await api(`/risk/rules/${rule.rule_id}`, {
        method: "PATCH",
        body: {
          weight: Number.isFinite(weight) ? weight : rule.weight,
          enabled: enabled === undefined ? rule.enabled : enabled,
        },
      });
      refresh();
    } catch (err: any) {
      setRuleError(err.message);
    }
  };

  const metrics = overview?.metrics;

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Risk overview</h1>
          <p>
            The central risk engine is deterministic. Each score combines weighted rule hits with a
            probabilistic OR, and every assessment keeps its full factor list. Feedback labels from
            analysts drive the precision and false-positive metrics below.
          </p>
        </div>
        <button className="btn btn-ghost btn-sm" onClick={refresh}>
          Refresh
        </button>
      </div>

      {error && <ErrorBox message={error} onRetry={loadOverview} />}
      {!overview && !error && <Spinner label="Loading risk overview…" />}

      {overview && (
        <>
          <div className="grid grid-4">
            <StatCard label="Assessments" value={metrics.total_assessments} hint={`${metrics.flagged_assessments} flagged at 25+`} />
            <StatCard label="Labeled by analysts" value={metrics.labeled_assessments} hint={`${metrics.true_positives_labeled} marked true positive`} />
            <StatCard
              label="Measured precision"
              value={metrics.measured_precision === null ? "n/a" : `${(metrics.measured_precision * 100).toFixed(1)}%`}
              hint="Needs analyst labels"
            />
            <StatCard
              label="False-positive rate"
              value={metrics.false_positive_rate === null ? "n/a" : `${(metrics.false_positive_rate * 100).toFixed(1)}%`}
              hint={`${metrics.false_positives_reported} reported`}
              tone="medium"
            />
          </div>

          <div className="grid grid-2">
            <Card title="Assessment levels">
              <CountBars data={overview.distribution} />
              <p className="muted small" style={{ marginTop: 10 }}>
                {overview.rule_count} rules registered, including the correlation rule INTL-CORR.
              </p>
            </Card>
            <Card title="Most triggered rules">
              {overview.top_rules.length === 0 ? (
                <Empty text="No rule hits recorded yet." />
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Rule</th>
                        <th>Title</th>
                        <th className="num">Hits</th>
                        <th className="num">Max score</th>
                      </tr>
                    </thead>
                    <tbody>
                      {overview.top_rules.map((rule: any) => (
                        <tr key={rule.rule_id}>
                          <td className="mono">{rule.rule_id}</td>
                          <td>{rule.title}</td>
                          <td className="num">{rule.count}</td>
                          <td className="num">{rule.max_score.toFixed(1)}</td>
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

      <Card
        title="Risk assessments"
        subtitle="Open an event from the feed for the full explanation. Feedback here updates the metrics."
        actions={
          <select value={level} onChange={(e) => { setLevel(e.target.value); setPage(1); }} style={{ width: 160 }}>
            <option value="">All levels</option>
            <option value="low">low</option>
            <option value="medium">medium</option>
            <option value="high">high</option>
            <option value="critical">critical</option>
          </select>
        }
      >
        {rowsError && <ErrorBox message={rowsError} onRetry={loadRows} />}
        {!rows && !rowsError && <Spinner label="Loading assessments…" />}
        {rows && rows.items.length === 0 && <Empty text="No assessments match this filter." />}
        {rows && rows.items.length > 0 && (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Event</th>
                    <th>Module</th>
                    <th>Entity</th>
                    <th>Level</th>
                    <th className="num">Score</th>
                    <th>Rules</th>
                    <th>Feedback</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.items.map(({ assessment, event }) => (
                    <tr key={assessment.id}>
                      <td className="nowrap small">{assessment.created_at ? new Date(assessment.created_at).toLocaleString() : "—"}</td>
                      <td className="title-cell">{event?.title ?? assessment.event_id}</td>
                      <td>{event?.source_module ?? "—"}</td>
                      <td className="mono small">{event?.entity_id ?? "—"}</td>
                      <td><Badge value={assessment.level} /></td>
                      <td className="num">{assessment.score.toFixed(1)}</td>
                      <td className="mono small">{assessment.rule_ids.join(", ") || "—"}</td>
                      <td>
                        {assessment.is_false_positive === null || assessment.is_false_positive === undefined ? (
                          can("admin", "analyst") ? (
                            <div className="row gap">
                              <button className="btn btn-ghost btn-sm" onClick={() => sendFeedback(assessment.id, true)}>
                                FP
                              </button>
                              <button className="btn btn-ghost btn-sm" onClick={() => sendFeedback(assessment.id, false)}>
                                TP
                              </button>
                            </div>
                          ) : (
                            <span className="muted small">unlabeled</span>
                          )
                        ) : (
                          <Badge value={assessment.is_false_positive ? "false_positive" : "true_positive"} />
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination page={rows.page} pages={rows.pages} onPage={setPage} />
          </>
        )}
      </Card>

      <Card
        title="Detection rules and weights"
        subtitle="Admins can tune weights (0 to 3) or disable a rule. Every change is audited."
      >
        {ruleError && <ErrorBox message={ruleError} />}
        {rules.length === 0 ? (
          <Spinner label="Loading rules…" />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>Module</th>
                  <th>Title</th>
                  <th>Description</th>
                  <th className="num">Weight</th>
                  <th>Enabled</th>
                  {can("admin") && <th />}
                </tr>
              </thead>
              <tbody>
                {rules.map((rule) => (
                  <tr key={rule.rule_id}>
                    <td className="mono">{rule.rule_id}</td>
                    <td>{rule.module}</td>
                    <td>{rule.title}</td>
                    <td className="small muted">{rule.description}</td>
                    <td className="num">
                      {can("admin") ? (
                        <input
                          type="number"
                          step="0.1"
                          min="0"
                          max="3"
                          style={{ width: 80 }}
                          value={weights[rule.rule_id] ?? String(rule.weight)}
                          onChange={(e) =>
                            setWeights((current) => ({ ...current, [rule.rule_id]: e.target.value }))
                          }
                        />
                      ) : (
                        rule.weight
                      )}
                    </td>
                    <td><Badge value={rule.enabled ? "active" : "disabled"} /></td>
                    {can("admin") && (
                      <td>
                        <div className="row gap">
                          <button className="btn btn-ghost btn-sm" onClick={() => applyRule(rule)}>
                            Save
                          </button>
                          <button className="btn btn-ghost btn-sm" onClick={() => applyRule(rule, !rule.enabled)}>
                            {rule.enabled ? "Disable" : "Enable"}
                          </button>
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
