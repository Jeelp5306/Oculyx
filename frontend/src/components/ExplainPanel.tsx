import { useEffect, useState } from 'react';
import { api, ApiError } from '../api/client';
import type { ExplanationResponse } from '../types';

export function ExplainPanel({
  kind,
  targetId,
  tactics = [],
  attackIds = [],
}: {
  kind: 'alert' | 'incident';
  targetId: string;
  tactics?: string[];
  attackIds?: string[];
}) {
  const [explanation, setExplanation] = useState<ExplanationResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showPreview, setShowPreview] = useState(false);

  useEffect(() => {
    setExplanation(null);
    setError(null);
    setShowPreview(false);
  }, [kind, targetId]);

  async function handleExplain(refresh = false) {
    setLoading(true);
    setError(null);
    try {
      const res =
        kind === 'alert'
          ? await api.explainAlert(targetId, refresh)
          : await api.explainIncident(targetId, refresh);
      setExplanation(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to generate explanation.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="explain-box stack-md" aria-label="Plain-English explanation">
      <div className="panel-head" style={{ marginBottom: 0 }}>
        <div className="badge-row">
          <h3>Plain-English Explanation</h3>
          {explanation ? (
            <>
              <span className={`tag-pill ${explanation.source === 'ai' ? 'tag-accent' : ''}`}>
                {explanation.source === 'ai' ? 'AI-generated' : 'Template fallback'}
              </span>
              {explanation.cached ? <span className="tag-pill">Cached</span> : null}
            </>
          ) : null}
        </div>

        <div className="row-actions">
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={loading}
            onClick={() => handleExplain(false)}
          >
            {loading ? 'Explaining...' : explanation ? 'Explain' : `Explain ${kind}`}
          </button>
          {explanation ? (
            <button
              type="button"
              className="btn btn-secondary btn-xs"
              disabled={loading}
              onClick={() => handleExplain(true)}
            >
              Refresh
            </button>
          ) : null}
        </div>
      </div>

      {tactics.length > 0 || attackIds.length > 0 ? (
        <div className="badge-row">
          {tactics.map((t) => (
            <span key={t} className="tag-pill">
              Tactic: {t}
            </span>
          ))}
          {attackIds.map((id) => (
            <span key={id} className="tag-pill mono">
              {id}
            </span>
          ))}
        </div>
      ) : null}

      {error ? (
        <div className="form-error" role="alert">
          {error}
        </div>
      ) : null}

      {!explanation && !loading && !error ? (
        <p className="muted small-meta">
          Generates a redacted-safe summary, severity rationale, benign hypotheses, and next steps.
        </p>
      ) : null}

      {explanation ? (
        <div className="stack-md">
          <div className="stack-xs">
            <span className="muted small-meta">Why it fired</span>
            <p>{explanation.why_fired}</p>
          </div>

          {explanation.severity_reasoning ? (
            <div className="stack-xs">
              <span className="muted small-meta">Severity reasoning</span>
              <p>{explanation.severity_reasoning}</p>
            </div>
          ) : null}

          {explanation.benign_causes.length > 0 ? (
            <div className="stack-xs">
              <span className="muted small-meta">Likely benign causes</span>
              <ul className="plain-list">
                {explanation.benign_causes.map((c, idx) => (
                  <li key={idx}>{c}</li>
                ))}
              </ul>
            </div>
          ) : null}

          {explanation.next_steps.length > 0 ? (
            <div className="stack-xs">
              <span className="muted small-meta">Recommended next steps</span>
              <ul className="plain-list">
                {explanation.next_steps.map((s, idx) => (
                  <li key={idx}>{s}</li>
                ))}
              </ul>
            </div>
          ) : null}

          {explanation.redacted_preview.length > 0 ? (
            <div>
              <button
                type="button"
                className="link-btn small-meta"
                onClick={() => setShowPreview((v) => !v)}
              >
                {showPreview
                  ? `Hide redacted evidence (${explanation.redacted_preview.length})`
                  : `Show redacted evidence (${explanation.redacted_preview.length})`}
              </button>
              {showPreview ? (
                <div className="stack-xs" style={{ marginTop: '8px' }}>
                  {explanation.redacted_preview.map((ev) => (
                    <div key={ev.event_id} className="event-card">
                      <div className="event-card-head">
                        <span className="mono">{ev.source}</span>
                        <span className="muted mono small-meta">{ev.timestamp}</span>
                        {ev.user ? <span className="tag-pill mono">user={ev.user}</span> : null}
                        {ev.src_ip ? <span className="tag-pill mono">ip={ev.src_ip}</span> : null}
                      </div>
                      <p className="event-msg">{ev.message}</p>
                      {ev.command_line ? <pre className="mono-raw">{ev.command_line}</pre> : null}
                    </div>
                  ))}
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
