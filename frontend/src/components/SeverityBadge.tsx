import type { Severity } from '../types';
import { SEVERITY_LABEL } from '../utils/format';

export function SeverityIcon({ severity, size = 14 }: { severity: Severity; size?: number }) {
  switch (severity) {
    case 'critical':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" aria-hidden="true" className="sev-icon">
          <polygon
            points="5,1 11,1 15,5 15,11 11,15 5,15 1,11 1,5"
            fill="currentColor"
            fillOpacity="0.2"
            stroke="currentColor"
            strokeWidth="1.5"
          />
          <line x1="8" y1="4.5" x2="8" y2="8.8" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
          <circle cx="8" cy="11.5" r="0.9" fill="currentColor" />
        </svg>
      );
    case 'high':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" aria-hidden="true" className="sev-icon">
          <polygon
            points="8,1.5 14.8,14 1.2,14"
            fill="currentColor"
            fillOpacity="0.2"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinejoin="round"
          />
          <line x1="8" y1="6" x2="8" y2="9.8" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
          <circle cx="8" cy="12" r="0.85" fill="currentColor" />
        </svg>
      );
    case 'medium':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" aria-hidden="true" className="sev-icon">
          <polygon
            points="8,1.2 14.8,8 8,14.8 1.2,8"
            fill="currentColor"
            fillOpacity="0.2"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinejoin="round"
          />
        </svg>
      );
    case 'low':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" aria-hidden="true" className="sev-icon">
          <circle
            cx="8"
            cy="8"
            r="6"
            fill="currentColor"
            fillOpacity="0.2"
            stroke="currentColor"
            strokeWidth="1.5"
          />
        </svg>
      );
  }
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`sev-inline sev-${severity}`}>
      <SeverityIcon severity={severity} size={13} />
      <span>{SEVERITY_LABEL[severity]}</span>
    </span>
  );
}
