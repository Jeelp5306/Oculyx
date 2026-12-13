import type { ReactNode } from 'react';
import type { AlertStatus, DeviceStatus } from '../types';

export function SkeletonRows({ rows = 5 }: { rows?: number }) {
  return (
    <div className="skeleton-wrap" aria-busy="true" aria-label="Loading data">
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="skeleton-row" />
      ))}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="state-box">
      <h3>{title}</h3>
      <p className="muted">{description}</p>
      {action ? <div className="state-action">{action}</div> : null}
    </div>
  );
}

export function ErrorState({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="state-box state-error" role="alert">
      <h3>Unable to load data</h3>
      <p>{message}</p>
      {onRetry ? (
        <button type="button" className="btn btn-secondary" onClick={onRetry}>
          Retry
        </button>
      ) : null}
    </div>
  );
}

export function DeviceStatusBadge({ status }: { status: DeviceStatus }) {
  const cls =
    status === 'Online'
      ? 'status-online'
      : status === 'Delayed'
        ? 'status-delayed'
        : status === 'Offline'
          ? 'status-offline'
          : 'status-revoked';
  const symbol = status === 'Online' ? '●' : status === 'Delayed' ? '◐' : status === 'Offline' ? '○' : '✕';
  return (
    <span className={`status-pill ${cls}`}>
      <span aria-hidden="true">{symbol}</span>
      <span>{status}</span>
    </span>
  );
}

export function AlertStatusBadge({ status }: { status: AlertStatus }) {
  const labelMap: Record<AlertStatus, string> = {
    new: 'New',
    acknowledged: 'Acknowledged',
    closed: 'Closed',
    false_positive: 'False Positive',
  };
  return <span className={`status-pill alert-status-${status}`}>{labelMap[status]}</span>;
}
