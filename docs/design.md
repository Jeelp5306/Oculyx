# UI/UX Design: Hybrid SIEM Dashboard

## 1. Principles
1. Most urgent first.
2. Reach any raw log within 3 clicks from the overview.
3. Never rely on colour alone: always show a text label and icon.
4. Always explain why an event received its severity.

## 2. Design tokens (dark theme default)

| Token | Value |
|---|---|
| Background | #0F172A |
| Panel | #1E293B |
| Text | #F1F5F9 |
| Muted text | #94A3B8 |
| Accent | #38BDF8 |
| Critical | #F87171, icon: octagon |
| High | #FB923C, icon: triangle |
| Medium | #FACC15, icon: diamond |
| Low | #60A5FA, icon: circle |

Fonts: Inter for UI, JetBrains Mono for logs. Spacing in steps of 4 px. Check contrast to WCAG AA.

## 3. Navigation
Left sidebar: Overview, Alerts, Log Explorer, Devices, Rules, Reports, Settings, Audit Trail.
Top bar: time range, global search, live/pause toggle, user menu.

## 4. Screens

### 4.1 Overview
```
+----------+----------+----------+----------+
| CRITICAL |   HIGH   |  MEDIUM  |   LOW    |
|    3     |    17    |    64    |  12,480  |
+----------+----------+----------+----------+
| Events over time (stacked by severity)    |
+---------------------+---------------------+
| Top devices at risk | Device health by OS |
+---------------------+---------------------+
| Latest open Critical and High alerts      |
+-------------------------------------------+
```
Clicking a severity card opens the Log Explorer with that filter.

### 4.2 Severity sections
Tabs on Alerts and Log Explorer: **All | Critical | High | Medium | Low**, each with a live count.

### 4.3 Alerts
Columns: severity, title, device, OS, user, count, first seen, last seen, status, assignee.
Actions: acknowledge, assign, comment, close, mark false positive (reason required).

### 4.4 Alert detail (side drawer)
Summary, why it fired (rule and ATT&CK tag), related events timeline, raw log, suggested next steps, history.

### 4.5 Log Explorer
Filter bar (severity, OS, device, user, IP, event code, time), virtualised table, expandable rows showing normalised fields and raw log.

### 4.6 Devices
Name, OS, agent version, last seen, status (Online, Delayed, Offline, Revoked), events per minute. "Add device" shows a one-time token and per-OS install steps.

### 4.7 Rules
List, enable/disable, edit, test against sample events, change history.

## 5. States
| State | Behaviour |
|---|---|
| Loading | Skeleton rows |
| Empty | Explain why and give the next action |
| Error | Plain message and retry button |
| Stale data | Banner with last update time. Never let old data look live |

## 6. Roles
| Action | Admin | Analyst | Auditor |
|---|---|---|---|
| View events and alerts | Yes | Yes | Yes |
| Update alerts | Yes | Yes | No |
| Manage devices, rules, users | Yes | No | No |
| View audit trail | Yes | No | Yes |

## 7. Safety and accessibility
- Render log text as plain text only. No HTML, and no automatic clickable links.
- Keyboard navigation for triage, visible focus, screen-reader labels.
- Desktop first; tablet supported; phone view limited to alert summary.
- Show times in the user's local zone with UTC on hover.
