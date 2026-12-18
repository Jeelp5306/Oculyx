import type { NavSection, UserRole } from '../types';
import { canMutateAdmin, canViewAudit } from '../utils/format';

interface NavItem {
  id: NavSection;
  label: string;
  auditOnly?: boolean;
  adminOnly?: boolean;
}

const PRIMARY_NAV: NavItem[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'alerts', label: 'Alerts' },
  { id: 'logs', label: 'Log Explorer' },
  { id: 'devices', label: 'Devices' },
  { id: 'rules', label: 'Rules' },
  { id: 'reports', label: 'Reports' },
  { id: 'settings', label: 'Settings' },
  { id: 'audit', label: 'Audit Trail', auditOnly: true },
];

const OPERATIONS_NAV: NavItem[] = [
  { id: 'incidents', label: 'Incidents' },
  { id: 'cases', label: 'Cases' },
  { id: 'playbooks', label: 'Playbooks' },
  { id: 'context', label: 'Assets & Intel' },
  { id: 'compliance', label: 'India Compliance' },
  { id: 'notifications', label: 'Notifications' },
  { id: 'users', label: 'Users', adminOnly: true },
  { id: 'system', label: 'Health & Setup' },
];

export function OculyxMark({ size = 24 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true" className="oculyx-mark">
      <path
        d="M2 12Q12 4.5 22 12Q12 19.5 2 12Z"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <circle cx="12" cy="12" r="3" fill="currentColor" />
    </svg>
  );
}

function NavIcon({ id }: { id: NavSection }) {
  const props = {
    width: 15,
    height: 15,
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 1.75,
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
    className: 'nav-icon',
    'aria-hidden': true as const,
  };

  switch (id) {
    case 'overview':
      return (
        <svg {...props}>
          <rect x="3" y="3" width="7" height="7" rx="1" />
          <rect x="14" y="3" width="7" height="7" rx="1" />
          <rect x="3" y="14" width="7" height="7" rx="1" />
          <rect x="14" y="14" width="7" height="7" rx="1" />
        </svg>
      );
    case 'alerts':
      return (
        <svg {...props}>
          <path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" />
          <path d="M13.73 21a2 2 0 0 1-3.46 0" />
        </svg>
      );
    case 'logs':
      return (
        <svg {...props}>
          <line x1="4" y1="6" x2="20" y2="6" />
          <line x1="4" y1="12" x2="14" y2="12" />
          <line x1="4" y1="18" x2="12" y2="18" />
          <circle cx="18" cy="16" r="3" />
          <line x1="20.2" y1="18.2" x2="22" y2="20" />
        </svg>
      );
    case 'devices':
      return (
        <svg {...props}>
          <rect x="3" y="4" width="18" height="12" rx="1.5" />
          <line x1="8" y1="20" x2="16" y2="20" />
          <line x1="12" y1="16" x2="12" y2="20" />
        </svg>
      );
    case 'rules':
      return (
        <svg {...props}>
          <line x1="4" y1="7" x2="20" y2="7" />
          <circle cx="9" cy="7" r="2" />
          <line x1="4" y1="17" x2="20" y2="17" />
          <circle cx="15" cy="17" r="2" />
        </svg>
      );
    case 'reports':
      return (
        <svg {...props}>
          <line x1="6" y1="20" x2="6" y2="14" />
          <line x1="12" y1="20" x2="12" y2="8" />
          <line x1="18" y1="20" x2="18" y2="4" />
        </svg>
      );
    case 'settings':
      return (
        <svg {...props}>
          <circle cx="12" cy="12" r="3" />
          <path d="M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-1.8-.3 1.6 1.6 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-1-1.5 1.6 1.6 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0 .3-1.8 1.6 1.6 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.5-1 1.6 1.6 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 1.8.3H9a1.6 1.6 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 1 1.5 1.6 1.6 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0-.3 1.8V9a1.6 1.6 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1Z" />
        </svg>
      );
    case 'audit':
      return (
        <svg {...props}>
          <circle cx="12" cy="12" r="9" />
          <polyline points="12 7 12 12 15.5 14" />
        </svg>
      );
    case 'incidents':
      return (
        <svg {...props}>
          <polygon points="12 2 22 20 2 20" />
        </svg>
      );
    case 'cases':
      return (
        <svg {...props}>
          <rect x="3" y="5" width="18" height="15" rx="1.5" />
          <path d="M8 5V3h8v2" />
        </svg>
      );
    case 'playbooks':
      return (
        <svg {...props}>
          <polygon points="6 4 20 12 6 20 6 4" />
        </svg>
      );
    case 'context':
      return (
        <svg {...props}>
          <circle cx="12" cy="12" r="9" />
          <line x1="3" y1="12" x2="21" y2="12" />
        </svg>
      );
    case 'compliance':
      return (
        <svg {...props}>
          <path d="M12 2l8 4v6c0 5-3.4 9-8 10-4.6-1-8-5-8-10V6l8-4Z" />
          <polyline points="9 12 11 14 15 10" />
        </svg>
      );
    case 'notifications':
      return (
        <svg {...props}>
          <path d="M4 5h16v11H7l-3 3V5Z" />
        </svg>
      );
    case 'system':
      return (
        <svg {...props}>
          <polyline points="3 12 7 12 10 5 14 19 17 12 21 12" />
        </svg>
      );
    case 'users':
      return (
        <svg {...props}>
          <circle cx="9" cy="8" r="3" />
          <path d="M3 20c0-3 3-5 6-5s6 2 6 5" />
          <path d="M17 11a3 3 0 0 0 0-6" />
          <path d="M21 20c0-2.2-1.5-4-3.5-4.7" />
        </svg>
      );
  }
}

export function Sidebar({
  active,
  role,
  openAlertCount,
  onNavigate,
}: {
  active: NavSection;
  role: UserRole;
  openAlertCount: number | null;
  onNavigate: (section: NavSection) => void;
}) {
  const renderNavBtn = (item: NavItem) => {
    const isActive = active === item.id;
    return (
      <button
        key={item.id}
        type="button"
        className={`nav-item ${isActive ? 'nav-item-active' : ''}`}
        aria-current={isActive ? 'page' : undefined}
        onClick={() => onNavigate(item.id)}
      >
        <span className="nav-item-left">
          <NavIcon id={item.id} />
          <span>{item.label}</span>
        </span>
        {item.id === 'alerts' && openAlertCount !== null && openAlertCount > 0 ? (
          <span className="nav-badge" aria-label={`${openAlertCount} alerts`}>
            {openAlertCount}
          </span>
        ) : null}
      </button>
    );
  };

  return (
    <aside className="sidebar" aria-label="Primary navigation">
      <div className="sidebar-header">
        <div className="sidebar-brand-mark">
          <OculyxMark size={20} />
        </div>
        <span className="sidebar-title">Oculyx</span>
        <span className="tag-pill mono small-meta">SIEM</span>
      </div>

      <nav className="sidebar-nav">
        {PRIMARY_NAV.filter((item) => !item.auditOnly || canViewAudit(role)).map(renderNavBtn)}
        <div className="sidebar-section-label">SOC &amp; Compliance</div>
        {OPERATIONS_NAV.filter((item) => !item.adminOnly || canMutateAdmin(role)).map(renderNavBtn)}
      </nav>

      <div className="sidebar-status-box">
        <div className="sidebar-status-row">
          <span className="muted">Ingest Engine</span>
          <span className="status-inline">
            <span className="live-dot live-dot-on" aria-hidden="true" />
            <span>Nominal</span>
          </span>
        </div>
        <div className="sidebar-status-row muted mono small-meta">
          <span>Schema v1.0</span>
          <span>ATT&amp;CK v19</span>
        </div>
      </div>
    </aside>
  );
}
