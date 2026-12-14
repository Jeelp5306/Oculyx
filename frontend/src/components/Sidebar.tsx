import type { NavSection, UserRole } from '../types';
import { canViewAudit } from '../utils/format';

interface NavItem {
  id: NavSection;
  label: string;
  auditOnly?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'incidents', label: 'Incidents' },
  { id: 'alerts', label: 'Alerts' },
  { id: 'logs', label: 'Log Explorer' },
  { id: 'cases', label: 'Cases' },
  { id: 'playbooks', label: 'Playbooks' },
  { id: 'rules', label: 'Detection & Rules' },
  { id: 'context', label: 'Assets & Intel' },
  { id: 'devices', label: 'Devices' },
  { id: 'compliance', label: 'India Compliance' },
  { id: 'notifications', label: 'Notifications' },
  { id: 'system', label: 'Health & Setup' },
  { id: 'reports', label: 'Reports' },
  { id: 'settings', label: 'Settings' },
  { id: 'audit', label: 'Audit Trail', auditOnly: true },
];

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
  return (
    <aside className="sidebar" aria-label="Primary navigation">
      <div className="sidebar-header">
        <svg width="22" height="22" viewBox="0 0 24 24" aria-hidden="true">
          <path
            d="M12 2L4 5.5v6.2c0 5 3.4 9.6 8 10.8 4.6-1.2 8-5.8 8-10.8V5.5L12 2z"
            fill="none"
            stroke="#38BDF8"
            strokeWidth="1.8"
          />
          <circle cx="12" cy="11.5" r="2.8" fill="#38BDF8" />
        </svg>
        <span className="sidebar-title">Hybrid SIEM</span>
      </div>

      <nav className="sidebar-nav">
        {NAV_ITEMS.filter((item) => !item.auditOnly || canViewAudit(role)).map((item) => {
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
        })}
      </nav>

      <div className="sidebar-footer muted">
        <span>Schema v1.0 · ATT&amp;CK v19</span>
      </div>
    </aside>
  );
}
