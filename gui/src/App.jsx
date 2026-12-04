import { useMemo, useState } from "react";

/* ───────────── helpers ───────────── */

function levelClass(level) {
  const n = String(level || "").toLowerCase();
  if (n.includes("high") || n.includes("critical")) return "high";
  if (n.includes("medium") || n.includes("med")) return "medium";
  if (n.includes("low")) return "low";
  return "none";
}

function toPercent(score) {
  const num = Number(score);
  if (!Number.isFinite(num)) return 0;
  const pct = num <= 1 ? num * 100 : num;
  return Math.max(0, Math.min(100, pct));
}

/* ───────────── tiny markdown renderer (no dependencies) ───────────── */

function renderInline(text, keyPrefix) {
  const nodes = [];
  const regex =
    /(`[^`]+`)|(\*\*[^*]+\*\*)|(\*[^*\s][^*]*\*)|(\[[^\]]+\]\([^)]+\))/g;
  let last = 0;
  let m;
  let i = 0;
  while ((m = regex.exec(text)) !== null) {
    if (m.index > last) nodes.push(text.slice(last, m.index));
    const t = m[0];
    const key = `${keyPrefix}-i${i++}`;
    if (t.startsWith("`")) {
      nodes.push(<code key={key}>{t.slice(1, -1)}</code>);
    } else if (t.startsWith("**")) {
      nodes.push(<strong key={key}>{t.slice(2, -2)}</strong>);
    } else if (t.startsWith("[")) {
      const lm = t.match(/\[([^\]]+)\]\(([^)]+)\)/);
      if (lm && /^https?:\/\//i.test(lm[2])) {
        nodes.push(
          <a key={key} href={lm[2]} target="_blank" rel="noreferrer">
            {lm[1]}
          </a>
        );
      } else {
        nodes.push(t);
      }
    } else {
      nodes.push(<em key={key}>{t.slice(1, -1)}</em>);
    }
    last = m.index + t.length;
  }
  if (last < text.length) nodes.push(text.slice(last));
  return nodes;
}

function renderItemText(text, key) {
  const kv = text.match(/^([A-Za-z][^:*`|]{0,40}):\s+(.+)$/);
  if (kv) {
    return (
      <>
        <span className="kv-label">{kv[1]}</span>
        <span className="kv-sep">:</span> {renderInline(kv[2], key)}
      </>
    );
  }
  return renderInline(text, key);
}

function buildList(items, start, keyBase) {
  const base = items[start].indent;
  const ordered = items[start].ordered;
  const lis = [];
  let i = start;
  while (i < items.length && items[i].indent >= base) {
    if (items[i].indent === base) {
      lis.push({ text: items[i].text, sub: null });
      i++;
    } else {
      const r = buildList(items, i, `${keyBase}-${i}`);
      if (lis.length) lis[lis.length - 1].sub = r.node;
      i = r.next;
    }
  }
  const Tag = ordered ? "ol" : "ul";
  return {
    node: (
      <Tag key={keyBase}>
        {lis.map((li, j) => (
          <li key={j}>
            {renderItemText(li.text, `${keyBase}-${j}`)}
            {li.sub}
          </li>
        ))}
      </Tag>
    ),
    next: i,
  };
}

function splitRow(line) {
  let s = line.trim();
  if (s.startsWith("|")) s = s.slice(1);
  if (s.endsWith("|")) s = s.slice(0, -1);
  return s.split("|").map((c) => c.trim());
}

function renderMarkdown(src) {
  const lines = String(src).replace(/\t/g, "  ").split(/\r?\n/);
  const out = [];
  let i = 0;
  let n = 0;

  const isHr = (l) => /^\s*([-*_])(\s*\1){2,}\s*$/.test(l);
  const isHeading = (l) => /^\s{0,3}#{1,6}\s+/.test(l);
  const isFence = (l) => /^\s*```/.test(l);
  const isListItem = (l) => /^\s*([-*+]|\d+[.)])\s+/.test(l);
  const isQuote = (l) => /^\s*>/.test(l);
  const isTableStart = (idx) =>
    lines[idx].includes("|") &&
    idx + 1 < lines.length &&
    /^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$/.test(lines[idx + 1]) &&
    lines[idx + 1].includes("-");

  while (i < lines.length) {
    const line = lines[i];

    if (!line.trim()) {
      i++;
      continue;
    }

    if (isFence(line)) {
      const buf = [];
      i++;
      while (i < lines.length && !isFence(lines[i])) {
        buf.push(lines[i]);
        i++;
      }
      i++;
      out.push(
        <pre key={`b${n++}`} className="md-code">
          <code>{buf.join("\n")}</code>
        </pre>
      );
      continue;
    }

    if (isHeading(line)) {
      const h = line.match(/^\s{0,3}(#{1,6})\s+(.*)$/);
      const level = h[1].length;
      const Tag = `h${level}`;
      out.push(
        <Tag key={`b${n++}`} className={`md-h md-h${level}`}>
          {renderInline(h[2].trim(), `h${n}`)}
        </Tag>
      );
      i++;
      continue;
    }

    if (isHr(line)) {
      out.push(<hr key={`b${n++}`} className="md-hr" />);
      i++;
      continue;
    }

    if (isTableStart(i)) {
      const head = splitRow(lines[i]);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].includes("|") && lines[i].trim()) {
        rows.push(splitRow(lines[i]));
        i++;
      }
      const k = n++;
      out.push(
        <div key={`b${k}`} className="md-table-wrap">
          <table className="md-table">
            <thead>
              <tr>
                {head.map((c, j) => (
                  <th key={j}>{renderInline(c, `t${k}-h${j}`)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r, ri) => (
                <tr key={ri}>
                  {r.map((c, ci) => (
                    <td key={ci}>{renderInline(c, `t${k}-${ri}-${ci}`)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
      continue;
    }

    if (isQuote(line)) {
      const buf = [];
      while (i < lines.length && isQuote(lines[i])) {
        buf.push(lines[i].replace(/^\s*>\s?/, ""));
        i++;
      }
      out.push(
        <blockquote key={`b${n++}`} className="md-quote">
          {renderMarkdown(buf.join("\n"))}
        </blockquote>
      );
      continue;
    }

    if (isListItem(line)) {
      const items = [];
      while (i < lines.length) {
        const l = lines[i];
        const m = l.match(/^(\s*)([-*+]|\d+[.)])\s+(.*)$/);
        if (m) {
          items.push({
            indent: m[1].length,
            ordered: /\d/.test(m[2]),
            text: m[3],
          });
          i++;
        } else if (!l.trim()) {
          if (i + 1 < lines.length && isListItem(lines[i + 1])) i++;
          else break;
        } else if (/^\s+/.test(l) && items.length && !isFence(l)) {
          items[items.length - 1].text += " " + l.trim();
          i++;
        } else {
          break;
        }
      }
      const r = buildList(items, 0, `l${n++}`);
      out.push(r.node);
      let next = r.next;
      while (next < items.length) {
        const r2 = buildList(items, next, `l${n++}`);
        out.push(r2.node);
        next = r2.next;
      }
      continue;
    }

    const buf = [line];
    i++;
    while (
      i < lines.length &&
      lines[i].trim() &&
      !isFence(lines[i]) &&
      !isHeading(lines[i]) &&
      !isHr(lines[i]) &&
      !isListItem(lines[i]) &&
      !isQuote(lines[i]) &&
      !isTableStart(i)
    ) {
      buf.push(lines[i]);
      i++;
    }
    out.push(
      <p key={`b${n++}`} className="md-p">
        {renderInline(buf.join("\n"), `p${n}`)}
      </p>
    );
  }

  return out;
}

/* ───────────── App ───────────── */

export default function App() {
  const [rawJson, setRawJson] = useState("");
  const [topK, setTopK] = useState(3);
  const [useCache, setUseCache] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [copied, setCopied] = useState(false);
  const [view, setView] = useState("formatted");

  const parsedAlert = useMemo(() => {
    if (!rawJson.trim()) return { state: "empty", data: null };
    try {
      return { state: "valid", data: JSON.parse(rawJson) };
    } catch {
      return { state: "invalid", data: null };
    }
  }, [rawJson]);

  const reportText = useMemo(() => {
    if (!result) return "";
    return result.report || JSON.stringify(result, null, 2);
  }, [result]);

  const reportNodes = useMemo(
    () => (result && result.report ? renderMarkdown(result.report) : null),
    [result]
  );

  async function handleRun(e) {
    e.preventDefault();
    setError("");

    let parsed;
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      setError("Invalid JSON");
      return;
    }

    setLoading(true);
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          alert: parsed,
          top_k: Number(topK),
          use_cache: Boolean(useCache),
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || `Request failed (${res.status})`);
      }
      setResult(data);
    } catch (err) {
      setError(err.message || "Request failed");
    } finally {
      setLoading(false);
    }
  }

  function handleClear() {
    setRawJson("");
    setError("");
    setResult(null);
  }

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(reportText);
      setCopied(true);
      setTimeout(() => setCopied(false), 1400);
    } catch {
      /* ignore */
    }
  }

  const triage = result?.triage || {};
  const riskScore = triage.risk_score ?? "—";
  const riskLevel = triage.risk_level || "—";
  const verdict = triage.verdict || "—";
  const lvl = levelClass(riskLevel);
  const pct = result ? toPercent(triage.risk_score) : 0;

  const alertId =
    parsedAlert.data && typeof parsedAlert.data === "object"
      ? parsedAlert.data.alert_id ?? parsedAlert.data.id
      : undefined;

  return (
    <div className="app">
      <form className="sheet" onSubmit={handleRun}>
        {/* ───── Header ───── */}
        <header className="head">
          <div className="brand">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z" />
              <path d="M9 12l2 2 4-4" />
            </svg>
            <h1>Mr. R Triage</h1>
          </div>

          <div className="controls">
            <div className="ctrl-group">
              <span className="ctrl-label">Top-K</span>
              <div className="toggle">
                {[1, 3, 5].map((k) => (
                  <button
                    type="button"
                    key={k}
                    className={`toggle-opt ${topK === k ? "toggle-active" : ""}`}
                    onClick={() => setTopK(k)}
                  >
                    {k}
                  </button>
                ))}
              </div>
            </div>

            <div className="ctrl-group">
              <span className="ctrl-label">Cache</span>
              <div className="toggle">
                <button
                  type="button"
                  className={`toggle-opt ${!useCache ? "toggle-active" : ""}`}
                  onClick={() => setUseCache(false)}
                >
                  Bypass
                </button>
                <button
                  type="button"
                  className={`toggle-opt ${useCache ? "toggle-active" : ""}`}
                  onClick={() => setUseCache(true)}
                >
                  Cache
                </button>
              </div>
            </div>
          </div>
        </header>

        {/* ───── Info row ───── */}
        <section className="info">
          <div className="cell">
            <span className="cell-label">Alert</span>
            <span className="cell-value">
              {alertId !== undefined ? alertId : "—"}
              {parsedAlert.state !== "empty" && (
                <span className={`json-flag flag-${parsedAlert.state}`}>
                  {parsedAlert.state === "valid" ? "✓ JSON" : "✕ JSON"}
                </span>
              )}
            </span>
          </div>

          <div className="cell">
            <span className="cell-label">AHP Risk Score</span>
            <span className="cell-value">
              {riskScore}
              <span className={`minibar lvl-${lvl}`}>
                <i style={{ width: `${pct}%` }} />
              </span>
            </span>
          </div>

          <div className="cell">
            <span className="cell-label">Risk Level</span>
            <span className={`cell-value tone-${lvl}`} style={{ textTransform: "capitalize" }}>
              {riskLevel}
            </span>
          </div>

          <div className="cell cell-verdict">
            <span className="cell-label">Verdict</span>
            <span className="cell-value" title={verdict}>
              {verdict}
            </span>
          </div>
        </section>

        {/* ───── Input | Output ───── */}
        <section className="cols">
          <div className="col">
            <div className="col-head">
              <span className="col-title">Alert JSON</span>
              <span className="muted-sm">{rawJson.length.toLocaleString()}</span>
            </div>

            <textarea
              className="json-input"
              placeholder="{ }"
              value={rawJson}
              onChange={(e) => setRawJson(e.target.value)}
              spellCheck={false}
            />

            {error && <div className="error-banner">{error}</div>}

            <div className="col-foot">
              <button type="button" className="btn-secondary" onClick={handleClear}>
                Clear
              </button>
              <button type="submit" className="btn-primary" disabled={loading}>
                {loading ? (
                  <>
                    <span className="spinner" /> Running
                  </>
                ) : (
                  "Run Triage"
                )}
              </button>
            </div>
          </div>

          <div className="col">
            <div className="col-head">
              <span className="col-title">Output</span>
              {result && (
                <div className="out-actions">
                  <div className="toggle">
                    <button
                      type="button"
                      className={`toggle-opt ${view === "formatted" ? "toggle-active" : ""}`}
                      onClick={() => setView("formatted")}
                    >
                      Formatted
                    </button>
                    <button
                      type="button"
                      className={`toggle-opt ${view === "raw" ? "toggle-active" : ""}`}
                      onClick={() => setView("raw")}
                    >
                      Raw
                    </button>
                  </div>
                  <button type="button" className="btn-ghost" onClick={handleCopy}>
                    {copied ? "Copied ✓" : "Copy"}
                  </button>
                </div>
              )}
            </div>

            <div className="output-body">
              {loading && (
                <div className="skeleton">
                  <span style={{ width: "72%" }} />
                  <span style={{ width: "94%" }} />
                  <span style={{ width: "58%" }} />
                  <span style={{ width: "84%" }} />
                  <span style={{ width: "66%" }} />
                </div>
              )}

              {!loading && result && view === "formatted" && reportNodes && (
                <article className="md">{reportNodes}</article>
              )}

              {!loading && result && (view === "raw" || !reportNodes) && (
                <pre className="report-pre">{reportText}</pre>
              )}

              {!loading && !result && <div className="empty">—</div>}
            </div>
          </div>
        </section>
      </form>
    </div>
  );
}
