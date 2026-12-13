import { useState } from 'react';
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

  if (buckets.length === 0) {
    return (
      <div className="chart-empty muted">
        No events recorded in the selected time range.
      </div>
    );
  }

  const width = 760;
  const height = 180;
  const padLeft = 40;
  const padRight = 12;
  const padTop = 12;
  const padBottom = 26;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;

  const totals = buckets.map((b) => b.critical + b.high + b.medium + b.low);
  const maxVal = Math.max(1, ...totals);
  const barStep = innerW / buckets.length;
  const barWidth = Math.max(6, Math.min(34, barStep * 0.68));

  const hovered = hoveredIdx !== null ? buckets[hoveredIdx] : null;

  return (
    <div className="chart-container">
      <div className="chart-legend">
        <span className="legend-item">
          <span className="legend-swatch" style={{ background: '#F87171' }} /> Critical
        </span>
        <span className="legend-item">
          <span className="legend-swatch" style={{ background: '#FB923C' }} /> High
        </span>
        <span className="legend-item">
          <span className="legend-swatch" style={{ background: '#FACC15' }} /> Medium
        </span>
        <span className="legend-item">
          <span className="legend-swatch" style={{ background: '#60A5FA' }} /> Low
        </span>
        {hovered ? (
          <span className="chart-hover-readout" title={`UTC: ${toUtcIso(hovered.bucket)}`}>
            {formatShortBucket(hovered.bucket, range)} — Crit {hovered.critical}, High {hovered.high}, Med{' '}
            {hovered.medium}, Low {hovered.low}
          </span>
        ) : null}
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="events-svg"
        role="img"
        aria-label="Events over time stacked by severity"
      >
        {[0, 0.5, 1].map((ratio) => {
          const y = padTop + innerH * (1 - ratio);
          const tickVal = Math.round(maxVal * ratio);
          return (
            <g key={ratio}>
              <line x1={padLeft} x2={width - padRight} y1={y} y2={y} stroke="#334155" strokeDasharray="3 3" />
              <text x={padLeft - 6} y={y + 4} textAnchor="end" fontSize="10" fill="#94A3B8">
                {tickVal}
              </text>
            </g>
          );
        })}

        {buckets.map((b, idx) => {
          const x = padLeft + idx * barStep + (barStep - barWidth) / 2;
          const segments: Array<{ key: string; count: number; color: string }> = [
            { key: 'low', count: b.low, color: '#60A5FA' },
            { key: 'medium', count: b.medium, color: '#FACC15' },
            { key: 'high', count: b.high, color: '#FB923C' },
            { key: 'critical', count: b.critical, color: '#F87171' },
          ];
          let currentY = padTop + innerH;

          return (
            <g
              key={b.bucket}
              onMouseEnter={() => setHoveredIdx(idx)}
              onMouseLeave={() => setHoveredIdx(null)}
            >
              {segments.map((seg) => {
                if (seg.count <= 0) return null;
                const h = Math.max(2, (seg.count / maxVal) * innerH);
                currentY -= h;
                return (
                  <rect
                    key={seg.key}
                    x={x}
                    y={currentY}
                    width={barWidth}
                    height={h}
                    rx="1.5"
                    fill={seg.color}
                    opacity={hoveredIdx === null || hoveredIdx === idx ? 0.92 : 0.45}
                  />
                );
              })}
              {(buckets.length <= 10 || idx % Math.ceil(buckets.length / 8) === 0) && (
                <text
                  x={x + barWidth / 2}
                  y={height - 6}
                  textAnchor="middle"
                  fontSize="10"
                  fill="#94A3B8"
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
