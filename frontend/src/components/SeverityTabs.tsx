import { useLayoutEffect, useRef, useState } from 'react';
import type { Severity } from '../types';
import { formatNumber, SEVERITY_LABEL, SEVERITY_ORDER } from '../utils/format';
import { SeverityIcon } from './SeverityBadge';

export function SeverityTabs({
  activeSeverity,
  counts,
  onSelect,
  ariaLabel,
}: {
  activeSeverity: Severity | '';
  counts: Record<Severity, number> | null;
  onSelect: (severity: Severity | '') => void;
  ariaLabel: string;
}) {
  const listRef = useRef<HTMLDivElement | null>(null);
  const btnRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [indicator, setIndicator] = useState<{ left: number; width: number; ready: boolean }>({
    left: 0,
    width: 0,
    ready: false,
  });

  useLayoutEffect(() => {
    function measure() {
      const key = activeSeverity || 'all';
      const el = btnRefs.current[key];
      if (!el) return;
      setIndicator({
        left: el.offsetLeft,
        width: el.offsetWidth,
        ready: true,
      });
    }
    measure();
    window.addEventListener('resize', measure);
    return () => window.removeEventListener('resize', measure);
  }, [activeSeverity, counts]);

  const totalAll = counts
    ? counts.critical + counts.high + counts.medium + counts.low
    : null;

  return (
    <div ref={listRef} className="sev-tabs" role="tablist" aria-label={ariaLabel}>
      <button
        ref={(el) => {
          btnRefs.current['all'] = el;
        }}
        type="button"
        role="tab"
        aria-selected={activeSeverity === ''}
        className={`sev-tab ${activeSeverity === '' ? 'sev-tab-active' : ''}`}
        onClick={() => onSelect('')}
      >
        <span>All</span>
        {totalAll !== null ? <span className="tab-count">{formatNumber(totalAll)}</span> : null}
      </button>

      {SEVERITY_ORDER.map((sev) => (
        <button
          key={sev}
          ref={(el) => {
            btnRefs.current[sev] = el;
          }}
          type="button"
          role="tab"
          aria-selected={activeSeverity === sev}
          className={`sev-tab ${activeSeverity === sev ? 'sev-tab-active' : ''}`}
          onClick={() => onSelect(sev)}
        >
          <span className={`sev-${sev} tab-sev-label`}>
            <SeverityIcon severity={sev} size={13} />
            <span>{SEVERITY_LABEL[sev]}</span>
          </span>
          {counts !== null ? (
            <span className="tab-count">{formatNumber(counts[sev] ?? 0)}</span>
          ) : null}
        </button>
      ))}

      {indicator.ready ? (
        <span
          className="sev-tabs-indicator"
          aria-hidden="true"
          style={{
            transform: `translateX(${indicator.left}px) scaleX(${indicator.width})`,
          }}
        />
      ) : null}
    </div>
  );
}
