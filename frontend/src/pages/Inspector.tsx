import React, { useState } from "react";
import { Link } from "react-router-dom";
import { Badge, Card, ErrorBox } from "../components/ui";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";

const MAX_FILE_BYTES = 32768;

export function Inspector() {
  const { can } = useAuth();
  const writer = can("admin", "analyst");
  const [text, setText] = useState("");
  const [filename, setFilename] = useState("");
  const [base64, setBase64] = useState("");
  const [fileNote, setFileNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<any | null>(null);

  const loadFile = (event: React.ChangeEvent<HTMLInputElement>) => {
    setError("");
    setResult(null);
    setFileNote("");
    const file = event.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
      setError(`File is too large. The offline inspector accepts up to ${MAX_FILE_BYTES} bytes.`);
      event.target.value = "";
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const value = String(reader.result ?? "");
      const comma = value.indexOf(",");
      setBase64(comma >= 0 ? value.slice(comma + 1) : value);
      setFilename(file.name);
      setText("");
      setFileNote(`Loaded ${file.name} (${file.size} bytes). It will be read as data only.`);
    };
    reader.onerror = () => setError("Could not read the selected file locally.");
    reader.readAsDataURL(file);
  };

  const analyze = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const payload = base64
        ? { filename: filename || undefined, content_base64: base64, content_type: "file", is_synthetic: true }
        : { filename: filename || undefined, content: text, content_type: "message", is_synthetic: true };
      setResult(await api("/inspector/analyze", { method: "POST", body: payload }));
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const clear = () => {
    setText("");
    setFilename("");
    setBase64("");
    setFileNote("");
    setResult(null);
    setError("");
  };

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Offline artifact inspector</h1>
          <p>
            Defensive reverse engineering for suspicious messages, scripts and small files. Content
            is analyzed as text only. It is never executed, never sent to any network, and the raw
            content is not stored. Only hashes and indicators are saved.
          </p>
        </div>
      </div>

      {!writer && (
        <div className="error-box">Artifact inspection needs the analyst or admin role.</div>
      )}

      <Card title="Inspect suspicious content" subtitle="Size limit: 32 KB for files. No execution, no network.">
        <form className="form-grid" onSubmit={analyze}>
          <label className="field full">
            Suspicious message or script text
            <textarea
              value={text}
              onChange={(e) => {
                setText(e.target.value);
                setBase64("");
                setFileNote("");
              }}
              placeholder="Paste an email, chat message, script or command line. Do not paste real customer secrets."
              disabled={!writer || Boolean(base64)}
              rows={8}
            />
          </label>
          <label className="field">
            File name (optional)
            <input
              value={filename}
              onChange={(e) => setFilename(e.target.value)}
              disabled={!writer}
              maxLength={255}
              placeholder="invoice.pdf.exe"
            />
          </label>
          <label className="field">
            Or load a file (max 32 KB)
            <input type="file" onChange={loadFile} disabled={!writer} />
          </label>
          {fileNote && <div className="full small muted">{fileNote}</div>}
          <div className="row gap wrap full">
            <button className="btn btn-primary" type="submit" disabled={!writer || busy || (!text.trim() && !base64)}>
              {busy ? "Inspecting offline…" : "Analyze offline"}
            </button>
            <button className="btn btn-ghost" type="button" onClick={clear} disabled={busy}>
              Clear
            </button>
          </div>
        </form>
        {error && (
          <div style={{ marginTop: 10 }}>
            <ErrorBox message={error} />
          </div>
        )}
      </Card>

      {result && (
        <Card
          title="Offline analysis result"
          subtitle="Indicators are fed into the normal detection and risk pipeline as an intelligence event."
        >
          <div className="result-box">
            <div className="row gap wrap" style={{ marginBottom: 8 }}>
              <Badge value={result.analysis.verdict} />
              <strong>Risk score {result.assessment.score}</strong>
              <span className="muted small">
                level {result.assessment.level} · confidence{" "}
                {(result.assessment.confidence * 100).toFixed(0)}% · file type {result.analysis.file_type}
              </span>
            </div>
            <div className="grid grid-4" style={{ marginBottom: 10 }}>
              <div className="stat-card">
                <span className="stat-label">Size (bytes)</span>
                <span className="stat-value">{result.analysis.size_bytes}</span>
              </div>
              <div className="stat-card">
                <span className="stat-label">Suspicious indicators</span>
                <span className="stat-value">{result.analysis.indicators.length}</span>
              </div>
              <div className="stat-card">
                <span className="stat-label">Extracted URLs</span>
                <span className="stat-value">{result.analysis.extracted.urls.length}</span>
              </div>
              <div className="stat-card">
                <span className="stat-label">Extracted IPs</span>
                <span className="stat-value">{result.analysis.extracted.ips.length}</span>
              </div>
            </div>
            <p className="small">
              Event risk <strong>{result.event.risk_score}</strong> · rules{" "}
              <span className="mono">{result.assessment.rule_ids.join(", ") || "none"}</span>
              {result.incident && (
                <>
                  {" "}
                  · incident{" "}
                  <Link to={`/incidents/${result.incident.id}`}>{result.incident.incident_number}</Link>
                </>
              )}
            </p>

            <h4>Hashes</h4>
            <div className="kv-grid">
              <div><span>SHA-256</span><strong className="mono small">{result.analysis.sha256}</strong></div>
              <div><span>SHA-1</span><strong className="mono small">{result.analysis.sha1}</strong></div>
              <div><span>MD5</span><strong className="mono small">{result.analysis.md5}</strong></div>
            </div>

            <h4>Suspicious indicators</h4>
            {result.analysis.indicators.length === 0 ? (
              <p className="small muted">No suspicious indicators were found by the offline rules.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Type</th>
                      <th>Signal</th>
                      <th>Detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.analysis.indicators.map((item: any, index: number) => (
                      <tr key={index}>
                        <td><Badge value={item.type} /></td>
                        <td className="mono small">{item.value}</td>
                        <td className="small">{item.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {(result.analysis.extracted.urls.length > 0 ||
              result.analysis.extracted.domains.length > 0 ||
              result.analysis.extracted.ips.length > 0) && (
              <>
                <h4>Extracted values (defanged for display)</h4>
                <p className="small mono">
                  URLs: {result.analysis.extracted.urls.map((u: string) => u.replace(/^http/, "hxxp")).join(" | ") || "—"}
                </p>
                <p className="small mono">Domains: {result.analysis.extracted.domains.join(", ") || "—"}</p>
                <p className="small mono">IPs: {result.analysis.extracted.ips.join(", ") || "—"}</p>
              </>
            )}
            <p className="small muted" style={{ marginTop: 8 }}>{result.analysis.safe_handling}</p>
          </div>
        </Card>
      )}
    </div>
  );
}
