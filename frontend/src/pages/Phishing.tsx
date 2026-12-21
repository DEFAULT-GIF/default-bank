import React, { useState } from "react";
import { Link } from "react-router-dom";
import { Badge, Card, ErrorBox } from "../components/ui";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";
import { ModuleDashboard } from "./ModuleDashboard";

export function Phishing() {
  const { can } = useAuth();
  const writer = can("admin", "analyst");
  const [url, setUrl] = useState("");
  const [urlResult, setUrlResult] = useState<any | null>(null);
  const [urlError, setUrlError] = useState("");
  const [urlBusy, setUrlBusy] = useState(false);
  const [report, setReport] = useState({ subject: "", message_text: "", url: "", entity_id: "mailbox-1" });
  const [reportResult, setReportResult] = useState<any | null>(null);
  const [reportError, setReportError] = useState("");
  const [reportBusy, setReportBusy] = useState(false);

  const analyze = async (event: React.FormEvent) => {
    event.preventDefault();
    setUrlBusy(true);
    setUrlError("");
    setUrlResult(null);
    try {
      setUrlResult(await api("/phishing/analyze-url", { method: "POST", body: { url } }));
    } catch (err: any) {
      setUrlError(err.message);
    } finally {
      setUrlBusy(false);
    }
  };

  const submitReport = async (event: React.FormEvent) => {
    event.preventDefault();
    setReportBusy(true);
    setReportError("");
    setReportResult(null);
    try {
      setReportResult(await api("/phishing/reports", { method: "POST", body: report }));
    } catch (err: any) {
      setReportError(err.message);
    } finally {
      setReportBusy(false);
    }
  };

  return (
    <ModuleDashboard
      module="phishing"
      title="Phishing intelligence"
      description="Offline URL and message analysis with explainable indicators. The analyzer never visits or fetches a reported link."
    >
      {!writer && (
        <div className="error-box">URL analysis and message reports need the analyst or admin role.</div>
      )}
      <div className="grid grid-2">
        <Card title="Analyze a suspicious URL" subtitle="Safe parsing only. No network requests are made.">
          <form className="form-grid" onSubmit={analyze}>
            <label className="field full">
              URL
              <input
                placeholder="http://example-login.xyz/account/verify"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                required
                disabled={!writer}
              />
            </label>
            <button className="btn btn-primary" type="submit" disabled={!writer || urlBusy}>
              {urlBusy ? "Analyzing…" : "Analyze URL"}
            </button>
          </form>
          {urlError && <div style={{ marginTop: 10 }}><ErrorBox message={urlError} /></div>}
          {urlResult && (
            <div className="result-box">
              <div className="row gap wrap" style={{ marginBottom: 8 }}>
                <Badge value={urlResult.analysis.verdict} />
                <strong>Risk score {urlResult.analysis.risk_score}</strong>
                <span className="muted small">
                  confidence {(urlResult.analysis.confidence * 100).toFixed(0)}% · host{" "}
                  {urlResult.analysis.host}
                </span>
              </div>
              {urlResult.analysis.indicators.length === 0 ? (
                <p className="small muted">No phishing indicators were found by the offline rules.</p>
              ) : (
                <ul className="plain-list">
                  {urlResult.analysis.indicators.map((item: any) => (
                    <li key={item.code}>
                      <strong>{item.label}</strong> (+{item.weight}) — <span className="small">{item.detail}</span>
                    </li>
                  ))}
                </ul>
              )}
              <p className="small" style={{ marginTop: 8 }}>
                Event risk <strong>{urlResult.event.risk_score}</strong> · rule{" "}
                <span className="mono">{urlResult.event.rule_id ?? "none"}</span>
                {urlResult.incident && (
                  <>
                    {" "}
                    · incident{" "}
                    <Link to={`/incidents/${urlResult.incident.id}`}>
                      {urlResult.incident.incident_number}
                    </Link>
                  </>
                )}
              </p>
            </div>
          )}
        </Card>

        <Card title="Report a suspicious message" subtitle="Keyword classification plus embedded URL analysis.">
          <form className="form-grid" onSubmit={submitReport}>
            <label className="field">
              Subject
              <input
                value={report.subject}
                onChange={(e) => setReport({ ...report, subject: e.target.value })}
                disabled={!writer}
              />
            </label>
            <label className="field">
              Report entity ID
              <input
                value={report.entity_id}
                onChange={(e) => setReport({ ...report, entity_id: e.target.value })}
                disabled={!writer}
              />
            </label>
            <label className="field full">
              URL in the message (optional)
              <input
                value={report.url}
                onChange={(e) => setReport({ ...report, url: e.target.value })}
                disabled={!writer}
              />
            </label>
            <label className="field full">
              Message text
              <textarea
                value={report.message_text}
                onChange={(e) => setReport({ ...report, message_text: e.target.value })}
                disabled={!writer}
                required
              />
            </label>
            <button className="btn btn-primary" type="submit" disabled={!writer || reportBusy}>
              {reportBusy ? "Submitting…" : "Submit report"}
            </button>
          </form>
          {reportError && <div style={{ marginTop: 10 }}><ErrorBox message={reportError} /></div>}
          {reportResult && (
            <div className="result-box">
              <div className="row gap wrap" style={{ marginBottom: 8 }}>
                <Badge value={reportResult.report_analysis.verdict} />
                <strong>Message risk {reportResult.report_analysis.risk_score}</strong>
              </div>
              {reportResult.report_analysis.factors.length === 0 ? (
                <p className="small muted">No social-engineering indicators were found.</p>
              ) : (
                <ul className="plain-list">
                  {reportResult.report_analysis.factors.map((factor: string, index: number) => (
                    <li key={index}>{factor}</li>
                  ))}
                </ul>
              )}
              <p className="small" style={{ marginTop: 8 }}>
                Event risk <strong>{reportResult.event.risk_score}</strong> · rules{" "}
                <span className="mono">{reportResult.assessment.rule_ids.join(", ") || "none"}</span>
                {reportResult.incident && (
                  <>
                    {" "}
                    · incident{" "}
                    <Link to={`/incidents/${reportResult.incident.id}`}>
                      {reportResult.incident.incident_number}
                    </Link>
                  </>
                )}
              </p>
            </div>
          )}
        </Card>
      </div>
    </ModuleDashboard>
  );
}
