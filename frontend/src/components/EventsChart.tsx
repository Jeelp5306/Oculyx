import { useEffect, useRef, useState } from 'react';
import type { TimeBucket, TimeRangeKey } from '../types';
import { formatShortBucket, toUtcIso } from '../utils/format';

export function EventsChart({
  buckets,
  range,
}: {
  buckets: TimeBucket[];
  range: TimeRangeKey;
}) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const hasAnimatedRef = useRef(false);
  const shouldAnimate = buckets.length > 0 && !hasAnimatedRef.current;

  useEffect(() => {
    if (buckets.length === 0 || hasAnimatedRef.current) return;
    const t = window.setTimeout(() => {
      hasAnimatedRef.current = true;
    }, 550);
    return () => window.clearTimeout(t);
  }, [buckets.length]);

  if (buckets.length === 0) {
    return (
      <div className="chart-empty muted">
        No events recorded in the selected time range.
      </div>
    );
  }

  const width = 920;
  const height = 200;
  const padLeft = 36;
  const padRight = 10;
  const padTop = 10;
  const padBottom = 26;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;

  const totals = buckets.map((b) => b.critical + b.high + b.medium + b.low);
  const maxVal = Math.max(1, ...totals);
  const barStep = innerW / buckets.length;
  const barWidth = Math.max(8, barStep * 0.84);

  const hovered = hoveredIdx !== null ? buckets[hoveredIdx] : null;

  return (
    <div className="chart-container">
      <div className="chart-legend chart-legend-right">
        {hovered ? (
          <span className="chart-hover-readout" title={`UTC: ${toUtcIso(hovered.bucket)}`}>
            {formatShortBucket(hovered.bucket, range)} — Crit {hovered.critical}, High {hovered.high}, Med{' '}
            {hovered.medium}, Low {hovered.low}
          </span>
        ) : null}
        <span className="legend-item">
          <span className="legend-swatch" style={{ background: 'var(--critical)' }} /> Critical
        </span>
        <span className="legend-item">
          <span className="legend-swatch" style={{ background: 'var(--high)' }} /> High
        </span>
        <span className="legend-item">
          <span className="legend-swatch" style={{ background: 'var(--medium)' }} /> Medium
        </span>
        <span className="legend-item">
          <span className="legend-swatch" style={{ background: 'var(--low)' }} /> Low
        </span>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className={`events-svg ${shouldAnimate ? 'events-svg-animate' : ''}`}
        role="img"
        aria-label="Events over time stacked by severity"
      >
        {[0, 0.5, 1].map((ratio) => {
          const y = padTop + innerH * (1 - ratio);
          const tickVal = Math.round(maxVal * ratio);
          return (
            <g key={ratio}>
              <line
                x1={padLeft}
                x2={width - padRight}
                y1={y}
                y2={y}
                pathLength={1}
                className="chart-grid-line"
                stroke="var(--border)"
                strokeDasharray={shouldAnimate ? undefined : '3 3'}
              />
              <text x={padLeft - 6} y={y + 4} textAnchor="end" fontSize="10" fill="var(--muted)">
                {tickVal}
              </text>
            </g>
          );
        })}

        {buckets.map((b, idx) => {
          const x = padLeft + idx * barStep + (barStep - barWidth) / 2;
          // Render bottom-up so top-down order reads Critical, High, Medium, Low
          const segments: Array<{ key: string; count: number; color: string }> = [
            { key: 'low', count: b.low, color: 'var(--low)' },
            { key: 'medium', count: b.medium, color: 'var(--medium)' },
            { key: 'high', count: b.high, color: 'var(--high)' },
            { key: 'critical', count: b.critical, color: 'var(--critical)' },
          ].filter((s) => s.count > 0);
          const gapPx = 1;
          const totalGaps = Math.max(0, segments.length - 1) * gapPx;
          const usableH = Math.max(4, innerH - totalGaps);
          let currentY = padTop + innerH;

          return (
            <g
              key={b.bucket}
              className="chart-bar-group"
              onMouseEnter={() => setHoveredIdx(idx)}
              onMouseLeave={() => setHoveredIdx(null)}
            >
              {segments.map((seg, segIdx) => {
                const h = Math.max(2, (seg.count / maxVal) * usableH);
                currentY -= h;
                const rectY = currentY;
                if (segIdx < segments.length - 1) {
                  currentY -= gapPx;
                }
                return (
                  <rect
                    key={seg.key}
                    x={x}
                    y={rectY}
                    width={barWidth}
                    height={h}
                    fill={seg.color}
                    stroke={hoveredIdx === idx ? 'var(--text)' : 'none'}
                    strokeWidth={hoveredIdx === idx ? 1 : 0}
                  />
                );
              })}
              {(buckets.length <= 10 || idx % Math.ceil(buckets.length / 8) === 0) && (
                <text
                  x={x + barWidth / 2}
                  y={height - 6}
                  textAnchor="middle"
                  fontSize="10"
                  fill="var(--muted)"
                >
                  {formatShortBucket(b.bucket, range)}
                </text>
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
}
