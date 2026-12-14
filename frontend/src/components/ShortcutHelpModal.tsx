import { useEffect } from 'react';

const SHORTCUTS: Array<{ keys: string; description: string }> = [
  { keys: '/', description: 'Focus search input' },
  { keys: 'g then o', description: 'Go to Overview / Role Home' },
  { keys: 'g then i', description: 'Go to Incidents' },
  { keys: 'g then a', description: 'Go to Alerts' },
  { keys: 'g then l', description: 'Go to Log Explorer' },
  { keys: 'g then c', description: 'Go to Cases' },
  { keys: 'g then p', description: 'Go to Playbooks' },
  { keys: 'g then r', description: 'Go to Detection & Rules' },
  { keys: 'g then m', description: 'Go to Assets, Intel & Attack Map' },
  { keys: 'g then d', description: 'Go to Devices' },
  { keys: 'g then k', description: 'Go to India Compliance (DPDP / CERT-In)' },
  { keys: 'g then n', description: 'Go to Notifications' },
  { keys: 'g then h', description: 'Go to Health & Setup' },
  { keys: 'j / k', description: 'Move active row selection down / up' },
  { keys: 'Enter', description: 'Open / expand active selected row' },
  { keys: 'Esc', description: 'Close active drawer or modal' },
  { keys: '?', description: 'Toggle this keyboard shortcuts help' },
];

export function ShortcutHelpModal({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  useEffect(() => {
    if (!open) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') onClose();
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-label="Keyboard shortcuts"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <h2>Keyboard Shortcuts</h2>
          <button type="button" className="btn btn-ghost" onClick={onClose} aria-label="Close shortcuts">
            ✕
          </button>
        </div>
        <div className="modal-body stack-md">
          <p className="muted">
            Shortcuts are active whenever focus is outside text inputs, textareas, and select menus.
          </p>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Shortcut</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {SHORTCUTS.map((s) => (
                  <tr key={s.keys}>
                    <td>
                      <kbd className="kbd mono">{s.keys}</kbd>
                    </td>
                    <td>{s.description}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
