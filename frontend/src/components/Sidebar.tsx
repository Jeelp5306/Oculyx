import type { NavSection, UserRole } from '../types';
import { canViewAudit } from '../utils/format';

interface NavItem {
  id: NavSection;
  label: string;
  auditOnly?: boolean;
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
  { id: 'system', label: 'Health & Setup' },
];

export function DrishtiMark({ size = 24 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true">
      <path
        d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6Z"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="12" cy="12" r="3" fill="none" stroke="currentColor" strokeWidth="1.75" />
      <circle cx="12" cy="12" r="1" fill="currentColor" />
    </svg>
  );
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
        <span>{item.label}</span>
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
        <DrishtiMark size={24} />
        <span className="sidebar-title">Drishti</span>
      </div>

      <nav className="sidebar-nav">
        {PRIMARY_NAV.filter((item) => !item.auditOnly || canViewAudit(role)).map(renderNavBtn)}
        <div className="sidebar-section-label">SOC Operations</div>
        {OPERATIONS_NAV.map(renderNavBtn)}
      </nav>

      <div className="sidebar-footer muted">
        <span>Drishti · Schema v1.0 · ATT&amp;CK v19</span>
      </div>
    </aside>
  );
}
