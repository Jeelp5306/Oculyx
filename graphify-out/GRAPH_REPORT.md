# Graph Report - siem dashboard  (2026-12-14)

## Corpus Check
- 101 files · ~147,683 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 4 file(s) not represented in the graph (top: (none) 2, .rules 1, .lock 1)

## Summary
- 2022 nodes · 6495 edges · 81 communities (71 shown, 10 thin omitted)
- Extraction: 90% EXTRACTED · 10% INFERRED · 0% AMBIGUOUS · INFERRED: 672 edges (avg confidence: 0.9)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `7b26e4cf`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- App.tsx
- test_opensearch_adapter_and_pipeline_worker
- Rule
- frontend
- compute_event_id
- outputs
- outputs
- Severity
- create_agent_router
- normaliser.py
- DeviceOS
- Storage
- package.json
- typing
- types.ts
- create_dashboard_router
- notifier.py
- nl_search.py
- _compile_condition
- test_tenants_assets_intel.py
- dashboard_api.py
- compilerOptions
- LogExplorerPage.tsx
- redact_connector
- Alert
- Action
- _format_utc_iso
- _make_event
- storage.py
- create_dashboard_app
- auth.py
- SkeletonRows
- 4. Playbooks
- 4. Screens
- enroll.sh
- hybrid-siem
- 3. Rules
- _normalize_utc
- Agent Setup Guide
- API Specification v1
- Product Requirements Document: Hybrid SIEM Dashboard
- Architecture: Hybrid SIEM
- Architecture: Hybrid SIEM
- Log Schema v1.0
- Delivery Phases
- _setup_dual_stack
- _normalize_utc
- Hybrid SIEM Dashboard — Agent Instructions
- Test Plan: Hybrid SIEM
- SIEM Dashboard: Feature Specs
- 01. Analyst Experience
- 06. Dashboard UX
- 02. Detection Engine
- 04. India Compliance and Deployment
- 03. Response and Case Management
- 05. Threat Intel and Context
- test_nl_search_and_layouts.py
- sigma.py
- Timestamp
- datetime
- CompliancePage.tsx
- test_compliance_and_health.py
- ContextPage.tsx
- OverviewPage.tsx
- ca.py
- playbooks.py
- test_playbooks_cases_notifications.py
- create_auth_router
- handle_telegram_ack_callback
- Any
- TTLCache
- execute_dsl_search
- _serve_case_report
- .create_enrolment_token
- Hybrid SIEM Dashboard (v1 MVP)
- intel.py
- datetime
- _sanitize_value
- replay_historical_rule

## God Nodes (most connected - your core abstractions)
1. `Storage` - 319 edges
2. `create_dashboard_router()` - 178 edges
3. `_format_utc_iso()` - 102 edges
4. `resolve_tenant_scope()` - 98 edges
5. `NormalizedEvent` - 81 edges
6. `_normalize_utc()` - 77 edges
7. `DeviceOS` - 74 edges
8. `DashboardAPIError` - 74 edges
9. `Severity` - 70 edges
10. `Alert` - 60 edges

## Surprising Connections (you probably didn't know these)
- `Conventions` --references--> `create_agent_app()`  [INFERRED]
  AGENTS.md → siem/agent_api.py
- `Conventions` --references--> `require_csrf()`  [INFERRED]
  AGENTS.md → siem/auth.py
- `Conventions` --references--> `require_roles()`  [INFERRED]
  AGENTS.md → siem/auth.py
- `Conventions` --references--> `require_session()`  [INFERRED]
  AGENTS.md → siem/auth.py
- `Conventions` --references--> `resolve_tenant_scope()`  [INFERRED]
  AGENTS.md → siem/auth.py

## Import Cycles
- None detected.

## Communities (81 total, 10 thin omitted)

### Community 0 - "App.tsx"
Cohesion: 0.07
Nodes (34): api, setActiveTenantId(), setCsrfToken(), setUnauthorizedHandler(), App(), handleLogout(), handleTenantChange(), onKeyDown() (+26 more)

### Community 1 - "test_opensearch_adapter_and_pipeline_worker"
Cohesion: 0.07
Nodes (16): Conventions, Repository Layout, InMemoryTopicBus, KafkaEnvelope, OpenSearchAdapter, PipelineResult, PipelineWorker, TopicConsumer (+8 more)

### Community 2 - "Rule"
Cohesion: 0.21
Nodes (4): evaluate_silent_devices(), builtin_rules(), Rule, test_builtin_rules_have_expected_attack_v19_mappings()

### Community 3 - "frontend"
Cohesion: 0.04
Nodes (44): build, depends_on, environment, networks, ports, volumes, POSTGRES_DB, POSTGRES_PASSWORD_FILE (+36 more)

### Community 4 - "compute_event_id"
Cohesion: 0.09
Nodes (15): adjust_severity_for_asset(), _compute_group_key(), DetectionResult, escalate_crown_jewel(), _event_matches_exclusions(), _match_r001(), _match_r004(), _match_r005() (+7 more)

### Community 5 - "outputs"
Cohesion: 0.06
Nodes (32): db, dummy, interval_sec, name, path, rate, read_from_tail, storage.type (+24 more)

### Community 6 - "outputs"
Cohesion: 0.06
Nodes (32): channels, db, dummy, event_data_as_map, interval_sec, name, rate, storage.type (+24 more)

### Community 7 - "Severity"
Cohesion: 0.18
Nodes (20): DetectionEngine, evaluate_heartbeat_silence(), _max_severity(), Action, Category, Severity, _sample_event(), _make_event() (+12 more)

### Community 8 - "create_agent_router"
Cohesion: 0.09
Nodes (16): AgentAPIError, _handle_api_error(), _handle_validation_error(), enroll_device(), renew_certificate(), EnrollRequest, EnrollResponse, _error_payload() (+8 more)

### Community 9 - "normaliser.py"
Cohesion: 0.21
Nodes (15): _detect_host_mismatch(), _extract_event_time(), _lookup_userdata(), NormalisationError, _normalise_auditd(), _normalise_journald(), _normalise_windows(), _parse_timestamp() (+7 more)

### Community 10 - "DeviceOS"
Cohesion: 0.14
Nodes (18): create_agent_app(), InternalCA, _make_csr(), test_s03_csr_subject_and_san_ignored_and_cert_identity_enforced(), test_storage_seeding_ca_persistence_and_invalid_csr(), test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history(), _enroll_device(), _make_csr() (+10 more)

### Community 12 - "package.json"
Cohesion: 0.10
Nodes (23): dependencies, react@^19.0.0, react-dom@^19.0.0, devDependencies, @types/react@^19.0.0, @types/react-dom@^19.0.0, typescript@^5.7.2, vite@^6.0.3 (+15 more)

### Community 13 - "typing"
Cohesion: 0.10
Nodes (8): create_user(), create_agent_server_app(), create_app(), _LazyASGIApp, main(), _serve_dual(), test_cookie_secure_env_override_for_local_http(), test_server_serves_static_frontend_without_shadowing_v1()

### Community 14 - "types.ts"
Cohesion: 0.05
Nodes (74): ApiError, appendTenantParam(), request(), requestBlob(), CASE_STATUS_LABELS, CASE_STATUSES, PlaybookTab, AlertHistoryEntry (+66 more)

### Community 15 - "create_dashboard_router"
Cohesion: 0.05
Nodes (84): DashboardAPIError, resolve_tenant_scope(), create_dashboard_router(), add_case_note_endpoint(), add_playbook_allowlist_endpoint(), add_rule_exclusion(), approve_playbook_run_endpoint(), bulk_enable_sigma() (+76 more)

### Community 16 - "notifier.py"
Cohesion: 0.19
Nodes (12): _notify_breach(), _build_channel_payload(), decrypt_channel_secrets(), _deliver_via_transport(), dispatch_notification(), NotificationValidationError, redact_channel(), _rule_matches() (+4 more)

### Community 17 - "nl_search.py"
Cohesion: 0.07
Nodes (22): _build_anomaly_alert(), _compute_volume_stats(), _enrich_baseline(), evaluate_baselines(), _extract_proc_name(), list_enriched_baselines(), mark_baseline_expected(), _parse_hour_value() (+14 more)

### Community 18 - "_compile_condition"
Cohesion: 0.21
Nodes (18): _compile_condition(), consume(), parse_and(), parse_not(), parse_or(), parse_predicate(), _cmp(), _contains() (+10 more)

### Community 19 - "test_tenants_assets_intel.py"
Cohesion: 0.27
Nodes (12): UserRole, IntelMatcher, _enroll_device(), _login(), _make_csr(), _mk_user(), _setup_clients(), test_f44_sqlite_migration_adds_tenant_id_to_legacy_db() (+4 more)

### Community 20 - "dashboard_api.py"
Cohesion: 0.08
Nodes (41): AlertUpdateRequest, AssetCreateRequest, AssetUpdateRequest, BaselineEvaluateRequest, BaselineExpectedRequest, CaseCreateRequest, CaseNoteRequest, CaseReportRequest (+33 more)

### Community 21 - "compilerOptions"
Cohesion: 0.11
Nodes (17): compilerOptions, allowImportingTsExtensions, isolatedModules, jsx, lib, module, moduleResolution, noEmit (+9 more)

### Community 22 - "LogExplorerPage.tsx"
Cohesion: 0.09
Nodes (19): ALLOWED_DSL_FIELDS, ALLOWED_DSL_OPS, filtersToDsl(), formatFilterValue(), LogExplorerPage(), addDslFilter(), handleSaveSearch(), NL_EXAMPLES (+11 more)

### Community 23 - "redact_connector"
Cohesion: 0.50
Nodes (3): configure_intel_connector(), list_intel_connectors(), redact_connector()

### Community 24 - "Alert"
Cohesion: 0.05
Nodes (43): Alert, _call_local_llm(), explain_alert(), explain_incident(), _parse_llm_json(), _redact_event_preview(), redact_payload(), redact_text() (+35 more)

### Community 25 - "Action"
Cohesion: 0.11
Nodes (20): DeadLetterRecord, normalize_batch(), normalize_record(), compute_event_id(), test_auditd_normalisation(), test_device_identity_never_trusted_from_payload_and_flags_mismatch(), test_journald_prevents_program_spoofing_from_message_text(), test_journald_sshd_and_sshd_session_variants() (+12 more)

### Community 27 - "_make_event"
Cohesion: 0.47
Nodes (9): DeviceOS, _login(), _make_event(), _setup_env(), test_t09_alert_grouping_workflow_optimistic_locking_and_detail(), test_t10_stats_match_stored_events_and_alerts(), test_t11_and_s02_event_search_filters_cursor_pagination_and_plain_text_q(), test_t12_device_tokens_device_health_and_silent_device_alert() (+1 more)

### Community 28 - "storage.py"
Cohesion: 0.11
Nodes (10): _decode_search_cursor(), _encode_search_cursor(), _check_lockout(), hash_password(), LoginRequest, MFARequest, compute_audit_entry_hash(), _decode_event_cursor() (+2 more)

### Community 29 - "create_dashboard_app"
Cohesion: 0.40
Nodes (6): _ev(), _login(), _mk_user(), test_baselines_14_day_learning_anomalies_and_expected_suppression(), test_historical_rule_replay_and_exclusion_tuning(), test_sigma_import_single_multidoc_zip_bulk_enable_and_mitre_coverage()

### Community 30 - "auth.py"
Cohesion: 0.11
Nodes (18): login(), ensure_user(), require_csrf(), require_roles(), _enforce_role(), require_session(), _resolve_runtime(), verify_password() (+10 more)

### Community 31 - "SkeletonRows"
Cohesion: 0.07
Nodes (27): normalizeEntityType(), DeviceStatusBadge(), EmptyState(), ErrorState(), SkeletonRows(), AuditPage(), BaselinesPanel(), MitreHeatmapPanel() (+19 more)

### Community 32 - "4. Playbooks"
Cohesion: 0.11
Nodes (17): 1. Roles and contacts (fill in), 2. Times, 3. Standard process, 4. Playbooks, 5. Suspected compromise of the SIEM, 6. Reporting, 7. Incident record template, 8. Closing an alert (+9 more)

### Community 34 - "4. Screens"
Cohesion: 0.12
Nodes (15): 1. Principles, 2. Design tokens (dark theme default), 3. Navigation, 4.1 Overview, 4.2 Severity sections, 4.3 Alerts, 4.4 Alert detail (side drawer), 4.5 Log Explorer (+7 more)

### Community 38 - "3. Rules"
Cohesion: 0.12
Nodes (15): 1. Rule standard, 2. Common behaviour, 3. Rules, 4. Suppression, 5. Next rules to consider, 6. Rule template, Detection Rules, R001 Windows audit log cleared (+7 more)

### Community 39 - "_normalize_utc"
Cohesion: 0.10
Nodes (30): auto_flag_dpdp_breaches(), build_certin_checklist(), build_certin_summary(), build_dpdp_controls_matrix(), build_dpdp_inventory(), build_dpdp_summary(), build_ntp_clock_skew_summary(), _build_onboarding_snippets() (+22 more)

### Community 40 - "Agent Setup Guide"
Cohesion: 0.15
Nodes (12): 1. Before you start, 2. Enrolment (Linux and macOS), 3. Linux, 4. Windows, 5. macOS, 6. Android (managed devices only), 7. Verify and troubleshoot, 8. Uninstall (+4 more)

### Community 41 - "API Specification v1"
Cohesion: 0.15
Nodes (12): 1. Two surfaces, 2. Errors, 3. Agent endpoints, 4. Dashboard endpoints, 5. Security rules, API Specification v1, GET /v1/events, PATCH /v1/alerts/{id} (+4 more)

### Community 42 - "Product Requirements Document: Hybrid SIEM Dashboard"
Cohesion: 0.15
Nodes (12): 10. Out of scope for v1, 11. Success measures, 1. Problem, 2. Goal, 3. Assumptions (change if wrong), 4. Users, 5. Platform scope, 6. Severity model (+4 more)

### Community 43 - "Architecture: Hybrid SIEM"
Cohesion: 0.17
Nodes (11): 1. Overview, 2. Technology choices, 3. Components, 4. Common event schema (modelled loosely on OCSF), 5. Severity logic, 6. Security of the SIEM itself, 7. Reliability, 8. Retention and sizing (+3 more)

### Community 44 - "Architecture: Hybrid SIEM"
Cohesion: 0.17
Nodes (11): 1. Overview, 2. Technology choices, 3. Components, 4. Common event schema (modelled loosely on OCSF), 5. Severity logic, 6. Security of the SIEM itself, 7. Reliability, 8. Retention and sizing (+3 more)

### Community 45 - "Log Schema v1.0"
Cohesion: 0.17
Nodes (11): 1. Fields, 2. Actions, 3. Source mapping, 4. event_id, 5. Samples, 6. Parser rules, Android, Linux (+3 more)

### Community 46 - "Delivery Phases"
Cohesion: 0.17
Nodes (11): Delivery Phases, Later, Phase 0: Setup (1 week), Phase 1: One log, end to end (2 weeks), Phase 2: Secure enrolment and Windows (2 weeks), Phase 3: Severity and detection (2 weeks), Phase 4: Dashboard and access control (3 weeks), Phase 5: Hardening and MVP release (2 weeks) (+3 more)

### Community 47 - "_setup_dual_stack"
Cohesion: 0.16
Nodes (12): KafkaConfig, OpenSearchConfig, _b64_cert(), _dash_login(), _gzip_json(), _make_rsa_csr(), _mint_and_enroll(), _setup_dual_stack() (+4 more)

### Community 48 - "_normalize_utc"
Cohesion: 0.14
Nodes (18): _apply_exclusion_to_rule(), _build_fp_exclusion_suggestion(), calculate_sla_due(), CaseError, CaseValidationError, check_sla_breaches(), _collect_linked_alert_ids(), create_case_record() (+10 more)

### Community 49 - "Hybrid SIEM Dashboard — Agent Instructions"
Cohesion: 0.25
Nodes (7): Commands, Commands, Conventions, Hybrid SIEM Dashboard — Agent Instructions, Hybrid SIEM Dashboard — Agent Instructions, Overview, Overview

### Community 50 - "Test Plan: Hybrid SIEM"
Cohesion: 0.25
Nodes (7): 1. Levels, 2. Functional tests, 3. Attack scenarios (lab only), 4. Non-functional tests, 5. Security tests, 6. Release criteria, Test Plan: Hybrid SIEM

### Community 51 - "SIEM Dashboard: Feature Specs"
Cohesion: 0.29
Nodes (6): Common conventions, Files, Priority tiers, Reference architecture (stack-agnostic), SIEM Dashboard: Feature Specs, Suggested build order

### Community 52 - "01. Analyst Experience"
Cohesion: 0.29
Nodes (6): 01. Analyst Experience, F1.1 Incident grouping + storytelling (P0), F1.2 One-click entity investigation (P1), F1.3 Explain this alert (P1), F1.4 Natural-language search (P0), Normalized event schema (prerequisite)

### Community 53 - "06. Dashboard UX"
Cohesion: 0.29
Nodes (6): 06. Dashboard UX, F6.1 Role-based home screens (P1), F6.2 Customizable widgets and saved views (P2), F6.3 Theme and accessibility (P2), F6.4 Notifications: WhatsApp / Telegram / email (P1), Non-functional requirements (all features)

### Community 54 - "02. Detection Engine"
Cohesion: 0.33
Nodes (5): 02. Detection Engine, F2.1 Sigma rule import (P1), F2.2 MITRE ATT&CK coverage heatmap (P1), F2.3 Rule replay / testing (P2), F2.4 Baseline / anomaly detection (P2)

### Community 55 - "04. India Compliance and Deployment"
Cohesion: 0.33
Nodes (5): 04. India Compliance and Deployment, F4.1 DPDP compliance dashboard (P0), F4.2 CERT-In mode (P0), F4.3 Lightweight one-server deployment (P0), F4.4 Multi-tenant / MSSP mode (P2)

### Community 56 - "03. Response and Case Management"
Cohesion: 0.40
Nodes (4): 03. Response and Case Management, F3.1 Playbook automation (P2), F3.2 Case management (P2), F3.3 Auto-generated incident reports (P3)

### Community 57 - "05. Threat Intel and Context"
Cohesion: 0.40
Nodes (4): 05. Threat Intel and Context, F5.1 Threat intel feeds (P1), F5.2 Live attack map + threat feed (P3), F5.3 Asset inventory and criticality (P1)

### Community 58 - "test_nl_search_and_layouts.py"
Cohesion: 0.16
Nodes (11): error_payload(), request_id(), create_dashboard_app(), _handle_api_error(), _handle_validation_error(), _login(), _mk_user(), _seed_events() (+3 more)

### Community 59 - "sigma.py"
Cohesion: 0.12
Nodes (27): import_sigma_rules(), RuleStatus, build_mitre_coverage(), bulk_enable_sigma_rules(), _compile_field_expr(), _compile_field_value(), _compile_selection_block(), _compile_sigma_condition() (+19 more)

### Community 60 - "Timestamp"
Cohesion: 0.09
Nodes (24): AlertDrawer(), handleSaveCommentOrAssign(), loadDetail(), submitUpdate(), EntityDrawer(), eventsToTimeline(), ClickableEntityType, EntityDrawerContext (+16 more)

### Community 62 - "CompliancePage.tsx"
Cohesion: 0.08
Nodes (22): CasesPage(), handleAddNote(), handleApplyExclusion(), handleCreateCase(), handleGenerateReport(), handleUpdateCase(), openCase(), CertinTab() (+14 more)

### Community 63 - "test_compliance_and_health.py"
Cohesion: 0.41
Nodes (9): _enroll_device(), _login(), _make_csr(), _mk_user(), _setup_apps(), test_f41_dpdp_personal_data_severity_boost_breach_workflow_consents_and_export(), test_f42_certin_countdown_report_checklist_ntp_and_audit_hash_chain_tamper(), test_f42_certin_retention_compliant_and_non_compliant_enforcement() (+1 more)

### Community 64 - "ContextPage.tsx"
Cohesion: 0.11
Nodes (10): AssetsTab(), ContextPage(), ContextTab, projectLonLat(), ThreatIntelTab(), ThreatMapTab(), IntelConnectorRecord, IOCRecord (+2 more)

### Community 65 - "OverviewPage.tsx"
Cohesion: 0.15
Nodes (24): EventsChart(), SeverityBadge(), SeverityIcon(), AlertStatusBadge(), AlertsPage(), DEFAULT_PERSONA_WIDGETS, defaultWidgetConfig(), mergeSavedWidgets() (+16 more)

### Community 66 - "ca.py"
Cohesion: 0.09
Nodes (5): CertificateError, CertificateVerificationError, InvalidCSRError, IssuedCertificate, _signing_hash()

### Community 67 - "playbooks.py"
Cohesion: 0.13
Nodes (17): approve_playbook_run(), check_safety_allowlist(), create_or_update_playbook(), _execute_steps(), _infer_target_type(), _is_rfc5737_doc_ip(), _normalize_user_token(), PlaybookAdapterRegistry (+9 more)

### Community 68 - "test_playbooks_cases_notifications.py"
Cohesion: 0.21
Nodes (8): playbook_matches_trigger(), _login(), _mk_user(), _seed_alert_and_incident(), test_cases_sla_breach_notification_fp_exclusion_and_reports(), _transport(), test_notifications_throttling_telegram_ack_rbac_and_tenant_isolation(), test_playbook_allowlist_dry_run_approval_and_rollback()

### Community 69 - "create_auth_router"
Cohesion: 0.15
Nodes (6): SlidingWindowRateLimiter, _cookie_secure(), create_auth_router(), logout(), _rate_limit(), verify_mfa()

### Community 70 - "handle_telegram_ack_callback"
Cohesion: 0.19
Nodes (6): _callback_hmac_key(), handle_telegram_ack_callback(), NotificationAuthError, NotificationError, sign_telegram_callback(), verify_telegram_callback()

### Community 71 - "Any"
Cohesion: 0.15
Nodes (5): AbuseIPDBConnector, AlienVaultOTXConnector, IntelConnector, MISPConnector, VirusTotalConnector

### Community 73 - "execute_dsl_search"
Cohesion: 0.33
Nodes (5): create_saved_search_endpoint(), dsl_search_endpoint(), list_saved_searches_endpoint(), nl_search_endpoint(), render_dsl_text()

### Community 74 - "_serve_case_report"
Cohesion: 0.67
Nodes (3): get_case_report_endpoint(), post_case_report_endpoint(), _serve_case_report()

### Community 76 - "Hybrid SIEM Dashboard (v1 MVP)"
Cohesion: 0.33
Nodes (5): Agent Setup, Docker Compose Stack, Hybrid SIEM Dashboard (v1 MVP + v2 SOC & India Compliance), Local Setup & Run, Test & Verification Commands

### Community 77 - "intel.py"
Cohesion: 0.18
Nodes (5): decrypt_api_key(), encrypt_api_key(), _get_fernet(), parse_assets_csv(), parse_iocs_csv()

### Community 78 - "datetime"
Cohesion: 0.10
Nodes (5): AlertConflictError, AlertHistoryEntry, AlertStatus, AlertValidationError, SuppressionRule

### Community 81 - "replay_historical_rule"
Cohesion: 0.40
Nodes (4): get_stats(), replay_historical_rule(), search_events(), _parse_utc_param()

## Knowledge Gaps
- **1 isolated node(s):** `hybrid-siem`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 721 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **10 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Storage` connect `Storage` to `test_opensearch_adapter_and_pipeline_worker`, `Rule`, `compute_event_id`, `create_agent_router`, `DeviceOS`, `typing`, `create_dashboard_router`, `notifier.py`, `nl_search.py`, `test_tenants_assets_intel.py`, `dashboard_api.py`, `Alert`, `_format_utc_iso`, `_make_event`, `storage.py`, `create_dashboard_app`, `auth.py`, `_normalize_utc`, `_setup_dual_stack`, `_normalize_utc`, `test_nl_search_and_layouts.py`, `sigma.py`, `datetime`, `test_compliance_and_health.py`, `ca.py`, `playbooks.py`, `test_playbooks_cases_notifications.py`, `create_auth_router`, `handle_telegram_ack_callback`, `.create_enrolment_token`, `intel.py`?**
  _High betweenness centrality (0.128) - this node is a cross-community bridge._
- **Are the 85 inferred relationships involving `Storage` (e.g. with `Conventions` and `PipelineWorker`) actually correct?**
  _`Storage` has 85 INFERRED edges - model-reasoned connections that need verification._
- **What connects `hybrid-siem` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `App.tsx` be split into smaller, more focused modules?**
  _Cohesion score 0.07402031930333818 - nodes in this community are weakly interconnected._
- **Why does `create_dashboard_router()` connect `create_dashboard_router` to `test_opensearch_adapter_and_pipeline_worker`, `Rule`, `compute_event_id`, `Storage`, `notifier.py`, `nl_search.py`, `test_tenants_assets_intel.py`, `dashboard_api.py`, `redact_connector`, `Alert`, `_make_event`, `auth.py`, `_normalize_utc`, `_normalize_utc`, `test_nl_search_and_layouts.py`, `sigma.py`, `playbooks.py`, `create_auth_router`, `handle_telegram_ack_callback`, `execute_dsl_search`, `_serve_case_report`, `.create_enrolment_token`, `intel.py`, `replay_historical_rule`?**
  _High betweenness centrality (0.040) - this node is a cross-community bridge._
- **Are the 4 inferred relationships involving `create_dashboard_router()` (e.g. with `UserRole` and `ComplianceValidationError`) actually correct?**
  _`create_dashboard_router()` has 4 INFERRED edges - model-reasoned connections that need verification._
- **Should `test_opensearch_adapter_and_pipeline_worker` be split into smaller, more focused modules?**
  _Cohesion score 0.07058823529411765 - nodes in this community are weakly interconnected._