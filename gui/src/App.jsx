import { useMemo, useState } from "react";

const SEGMENTS = 24;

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

    // fenced code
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

    // heading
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

    // horizontal rule
    if (isHr(line)) {
      out.push(<hr key={`b${n++}`} className="md-hr" />);
      i++;
      continue;
    }

    // table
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

    // blockquote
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

    // list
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
      // handle any leftover shallower items
      let next = r.next;
      while (next < items.length) {
        const r2 = buildList(items, next, `l${n++}`);
        out.push(r2.node);
        next = r2.next;
      }
      continue;
    }

    // paragraph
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

  const fieldChips = useMemo(() => {
    const d = parsedAlert.data;
    if (!d || typeof d !== "object" || Array.isArray(d)) return [];
    return Object.entries(d)
      .filter(([, v]) => ["string", "number", "boolean"].includes(typeof v))
      .slice(0, 6)
      .map(([k, v]) => `${k}: ${String(v).slice(0, 30)}`);
  }, [parsedAlert]);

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
      setError("Invalid JSON input. Paste a valid alert JSON object.");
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
      setError(err.message || "Failed to run triage.");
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
  const filled = Math.round((pct / 100) * SEGMENTS);

  const alertId =
    parsedAlert.data && typeof parsedAlert.data === "object"
      ? parsedAlert.data.alert_id ?? parsedAlert.data.id
      : undefined;

  return (
    <div className="app">
      {/* ───────── Top bar ───────── */}
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z" />
              <path d="M9 12l2 2 4-4" />
            </svg>
          </div>
          <div>
            <div className="brand-title">cyber-rag</div>
            <div className="brand-sub">Triage Runner</div>
          </div>
        </div>

        <div className="topbar-right">
          <span className="status-chip">
            <i className="status-dot" /> Ephemeral memory · No disk save
          </span>
          <span className="status-chip mono">POST /api/analyze</span>
        </div>
      </header>

      {/* ───────── Workspace ───────── */}
      <div className="workspace">
        {/* ── Left: input ── */}
        <form className="panel panel-input" onSubmit={handleRun}>
          <div className="panel-head">
            <div>
              <div className="panel-title">Alert input</div>
              <div className="panel-sub">Paste the alert, tune retrieval, run the pipeline</div>
            </div>
            <span
              className={`badge ${
                parsedAlert.state === "valid"
                  ? "badge-low"
                  : parsedAlert.state === "invalid"
                  ? "badge-high"
                  : "badge-none"
              }`}
            >
              {parsedAlert.state === "valid" && "✦ "}
              {parsedAlert.state === "valid"
                ? "Valid JSON"
                : parsedAlert.state === "invalid"
                ? "Invalid JSON"
                : "Waiting"}
            </span>
          </div>

          <div className="controls">
            <div className="control">
              <div className="label">Top-K</div>
              <div className="chips">
                {[1, 3, 5].map((k) => (
                  <button
                    type="button"
                    key={k}
                    className={`chip ${topK === k ? "chip-active" : ""}`}
                    onClick={() => setTopK(k)}
                  >
                    {k}
                  </button>
                ))}
              </div>
            </div>

            <div className="control">
              <div className="label">Cache</div>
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
                  Use cache
                </button>
              </div>
            </div>
          </div>

          <div className="editor">
            <div className="label-row">
              <div className="label">Alert JSON payload</div>
              <span className="muted-sm">{rawJson.length.toLocaleString()} chars</span>
            </div>
            <textarea
              className="json-input"
              placeholder='Paste raw alert JSON here (e.g. { "alert_id": 252, ... })'
              value={rawJson}
              onChange={(e) => setRawJson(e.target.value)}
              spellCheck={false}
            />
            {fieldChips.length > 0 && (
              <div className="chip-row">
                {fieldChips.map((c) => (
                  <span key={c} className="mini-chip">
                    {c}
                  </span>
                ))}
              </div>
            )}
            {error && <div className="error-banner">{error}</div>}
          </div>

          <div className="panel-foot">
            <button type="button" className="btn-secondary" onClick={handleClear}>
              Clear
            </button>
            <button type="submit" className="btn-primary" disabled={loading}>
              {loading ? (
                <>
                  <span className="spinner" /> Running…
                </>
              ) : (
                "Run Triage"
              )}
            </button>
          </div>
        </form>

        {/* ── Right: results ── */}
        <div className="results">
          {/* Compact summary */}
          <section className="panel panel-summary">
            <div className="sum-top">
              <div className="head-left">
                <div className="avatar">
                  {alertId !== undefined ? "#" + String(alertId).slice(-2) : "AL"}
                </div>
                <div>
                  <div className="panel-title">
                    {alertId !== undefined ? `Alert #${alertId}` : "No alert loaded"}
                  </div>
                  <div className="panel-sub">
                    Top-K {topK} · cache {useCache ? "on" : "bypass"}
                  </div>
                </div>
              </div>
              <span className={`badge badge-${lvl}`}>
                <span className="badge-dot" />
                Risk: {riskLevel}
              </span>
            </div>

            <div className="sum-main">
              <div className="sum-score">
                <div className="eyebrow">AHP risk score</div>
                <div className="big-number">{riskScore}</div>
              </div>

              <div className="sum-side">
                <div className="sum-line">
                  <span className={`verdict verdict-${lvl}`}>{verdict}</span>
                  <span className="muted-sm">
                    {result ? `${Math.round(pct)}% of max` : "—"}
                  </span>
                </div>
                <div className={`segbar lvl-${lvl}`}>
                  {Array.from({ length: SEGMENTS }).map((_, i) => (
                    <span key={i} className={i < filled ? "seg on" : "seg"} style={{ "--i": i }} />
                  ))}
                </div>
              </div>
            </div>
          </section>

          {/* Output */}
          <section className="panel panel-output">
            <div className="panel-head">
              <div>
                <div className="panel-title">Pipeline output</div>
                <div className="panel-sub">Generated in memory · cleared on refresh</div>
              </div>
              {result && (
                <div className="out-actions">
                  <div className="toggle toggle-sm">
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

              {!loading && !result && (
                <div className="empty">
                  <div className="empty-icon">
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                      <path d="M4 5h16M4 12h10M4 19h16" />
                    </svg>
                  </div>
                  <div className="empty-title">No output yet</div>
                  <div className="empty-sub">
                    Paste an alert on the left and press <b>Run Triage</b>. The report will appear here.
                  </div>
                </div>
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
