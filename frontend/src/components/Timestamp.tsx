import { formatLocalTime, toUtcIso } from '../utils/format';

export function Timestamp({ value }: { value: string | null | undefined }) {
  if (!value) {
    return <span className="muted">—</span>;
  }
  const utc = toUtcIso(value);
  return (
    <time dateTime={utc} title={`UTC: ${utc}`} className="ts-cell">
      {formatLocalTime(value)}
    </time>
  );
}
