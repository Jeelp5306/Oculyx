import { createContext, useContext, type MouseEvent } from 'react';
import type { EntityType } from '../types';

export type ClickableEntityType = EntityType | 'process';

export interface SelectedEntity {
  type: ClickableEntityType;
  value: string;
}

const EntityDrawerContext = createContext<((entity: SelectedEntity) => void) | null>(null);

export const EntityDrawerProvider = EntityDrawerContext.Provider;

const TYPE_LABEL: Record<ClickableEntityType, string> = {
  ip: 'IP',
  user: 'USER',
  host: 'HOST',
  domain: 'DOMAIN',
  hash: 'HASH',
  process: 'PROC',
};

export function normalizeEntityType(raw: string): ClickableEntityType {
  const low = raw.trim().toLowerCase();
  if (low === 'ip' || low === 'user' || low === 'host' || low === 'domain' || low === 'hash') {
    return low;
  }
  if (low === 'device') return 'host';
  if (low === 'process') return 'process';
  return 'host';
}

export function EntityLink({
  type,
  value,
  label,
  onSelect,
}: {
  type: ClickableEntityType;
  value: string;
  label?: string;
  onSelect?: (entity: SelectedEntity) => void;
}) {
  const ctxOpen = useContext(EntityDrawerContext);
  const openFn = onSelect ?? ctxOpen;

  function handleClick(e: MouseEvent<HTMLButtonElement>) {
    e.stopPropagation();
    if (openFn) {
      openFn({ type, value });
    }
  }

  return (
    <button
      type="button"
      className="entity-pill mono"
      onClick={handleClick}
      title={`Investigate ${type}: ${value}`}
    >
      <span className="entity-pill-kind">{TYPE_LABEL[type]}</span>
      <span>{label ?? value}</span>
    </button>
  );
}
