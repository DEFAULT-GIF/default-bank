import React, { useState } from "react";
import { Link } from "react-router-dom";
import { Badge, Card, ErrorBox } from "../components/ui";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";
import { ModuleDashboard } from "./ModuleDashboard";

const EMPTY_FORM = {
  entity_id: "acct-sim-1",
  amount: "250000",
  currency: "BDT",
  beneficiary_id: "beneficiary-sim-1",
  beneficiary_is_new: true,
  channel: "mobile_app",
  local_hour: 2,
  transaction_type: "transfer",
};

export function Transactions() {
  const { can } = useAuth();
  const writer = can("admin", "analyst");
  const [form, setForm] = useState(EMPTY_FORM);
  const [result, setResult] = useState<any | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const body = {
        entity_id: form.entity_id,
        amount: Number(form.amount),
        currency: form.currency,
        beneficiary_id: form.beneficiary_id,
        beneficiary_is_new: form.beneficiary_is_new,
        channel: form.channel,
        local_hour: Number(form.local_hour),
        transaction_type: form.transaction_type,
      };
      setResult(await api("/transactions/simulate", { method: "POST", body }));
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <ModuleDashboard
      module="transaction"
      title="Transaction anomaly monitoring"
      description="Simulation and explainable anomaly detection for transaction telemetry. DEFAULT BANK never initiates, executes or modifies real payments. Every simulated transaction is labeled synthetic."
    >
      <Card title="Simulate a synthetic transaction" subtitle="Generates a synthetic event and runs all transaction rules plus the correlation engine.">
        {!writer && <div className="error-box">Simulation needs the analyst or admin role.</div>}
        <form className="form-grid" onSubmit={submit}>
          <label className="field">
            Account entity ID
            <input value={form.entity_id} onChange={(e) => setForm({ ...form, entity_id: e.target.value })} disabled={!writer} required />
          </label>
          <label className="field">
            Amount
            <input type="number" min="1" step="1" value={form.amount} onChange={(e) => setForm({ ...form, amount: e.target.value })} disabled={!writer} required />
          </label>
          <label className="field">
            Currency
            <input value={form.currency} onChange={(e) => setForm({ ...form, currency: e.target.value })} disabled={!writer} />
          </label>
          <label className="field">
            Beneficiary ID
            <input value={form.beneficiary_id} onChange={(e) => setForm({ ...form, beneficiary_id: e.target.value })} disabled={!writer} />
          </label>
          <label className="field">
            Channel
            <select value={form.channel} onChange={(e) => setForm({ ...form, channel: e.target.value })} disabled={!writer}>
              <option value="mobile_app">mobile app</option>
              <option value="web">web</option>
              <option value="branch">branch</option>
              <option value="atm">ATM</option>
            </select>
          </label>
          <label className="field">
            Local hour (0–23)
            <input type="number" min="0" max="23" value={form.local_hour} onChange={(e) => setForm({ ...form, local_hour: Number(e.target.value) })} disabled={!writer} />
          </label>
          <label className="checkbox-row">
            <input type="checkbox" checked={form.beneficiary_is_new} onChange={(e) => setForm({ ...form, beneficiary_is_new: e.target.checked })} disabled={!writer} />
            New beneficiary
          </label>
          <button className="btn btn-primary" type="submit" disabled={!writer || busy}>
            {busy ? "Simulating…" : "Run simulation"}
          </button>
        </form>
        {error && <div style={{ marginTop: 10 }}><ErrorBox message={error} /></div>}
        {result && (
          <div className="result-box">
            <div className="row gap wrap" style={{ marginBottom: 8 }}>
              <Badge value={result.assessment.level} />
              <strong>Risk score {result.event.risk_score}</strong>
              <span className="muted small">confidence {(result.event.confidence * 100).toFixed(0)}%</span>
              <Badge value="synthetic" />
            </div>
            {result.assessment.factors.length === 0 ? (
              <p className="small muted">No transaction rule matched this event.</p>
            ) : (
              <ul className="plain-list">
                {result.assessment.factors.map((factor: any) => (
                  <li key={factor.rule_id}>
                    <span className="mono">{factor.rule_id}</span> <strong>{factor.title}</strong> — {factor.description}{" "}
                    <span className="muted small">(score {factor.score})</span>
                  </li>
                ))}
              </ul>
            )}
            <p className="small" style={{ marginTop: 8 }}>
              {result.incident ? (
                <>
                  Opened or updated incident{" "}
                  <Link to={`/incidents/${result.incident.id}`}>{result.incident.incident_number}</Link> ({result.incident.status})
                </>
              ) : (
                "No incident was opened for this event."
              )}
            </p>
          </div>
        )}
      </Card>
    </ModuleDashboard>
  );
}
