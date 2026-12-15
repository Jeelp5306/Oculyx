# Graph Report - siem dashboard  (2026-12-15)

## Corpus Check
- 111 files · ~151,751 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 6 file(s) not represented in the graph (top: (none) 2, .rules 1, .db-shm 1)

## Summary
- 2119 nodes · 6698 edges · 93 communities (81 shown, 12 thin omitted)
- Extraction: 90% EXTRACTED · 10% INFERRED · 0% AMBIGUOUS · INFERRED: 692 edges (avg confidence: 0.9)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `a2981a41`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- App.tsx
- test_opensearch_adapter_and_pipeline_worker
- evaluate_silent_devices
- frontend
- NormalizedEvent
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
- baselines.py
- _compile_condition
- test_tenants_assets_intel.py
- dashboard_api.py
- compilerOptions
- LogExplorerPage.tsx
- redact_connector
- Alert
- compute_event_id
- _format_utc_iso
- _make_event
- test_incidents_entities_explain.py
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
- DashboardAPIError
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
- .persist_ingest_batch
- CompliancePage.tsx
- test_compliance_and_health.py
- ContextPage.tsx
- OverviewPage.tsx
- ca.py
- nl_search.py
- test_playbooks_cases_notifications.py
- crypto_enroll.go
- explainer.py
- Any
- DeviceContext
- execute_dsl_search
- WindowsEventRecord
- InternalCA
- Hybrid SIEM Dashboard (v1 MVP)
- parse_iocs_csv
- _normalize_utc
- test_auth.py
- Config
- replay_historical_rule
- main.go
- event_xml.go
- require_client_cert
- ForwarderState
- _read_json_array_body
- test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history
- .get_retention_policy
- newForwarder
- decrypt_api_key
- siem-forwarder

## God Nodes (most connected - your core abstractions)
1. `Storage` - 319 edges
2. `create_dashboard_router()` - 177 edges
3. `_format_utc_iso()` - 102 edges
4. `resolve_tenant_scope()` - 98 edges
5. `NormalizedEvent` - 81 edges
6. `_normalize_utc()` - 77 edges
7. `DeviceOS` - 74 edges
8. `DashboardAPIError` - 73 edges
9. `Severity` - 70 edges
10. `Alert` - 60 edges

## Surprising Connections (you probably didn't know these)
- `Conventions` --references--> `InternalCA`  [INFERRED]
  AGENTS.md → siem/ca.py
- `Conventions` --references--> `Storage`  [INFERRED]
  AGENTS.md → siem/storage.py
- `Conventions` --references--> `GeoResolver`  [INFERRED]
  AGENTS.md → siem/intel.py
- `Conventions` --references--> `DetectionEngine`  [INFERRED]
  AGENTS.md → siem/detection.py
- `Repository Layout` --references--> `DetectionEngine`  [INFERRED]
  README.md → siem/detection.py

## Import Cycles
- None detected.

## Communities (93 total, 12 thin omitted)

### Community 0 - "App.tsx"
Cohesion: 0.07
Nodes (34): api, setActiveTenantId(), setCsrfToken(), setUnauthorizedHandler(), App(), handleLogout(), handleTenantChange(), onKeyDown() (+26 more)

### Community 1 - "test_opensearch_adapter_and_pipeline_worker"
Cohesion: 0.07
Nodes (11): Repository Layout, InMemoryTopicBus, KafkaConfig, KafkaEnvelope, OpenSearchAdapter, OpenSearchConfig, PipelineResult, PipelineWorker (+3 more)

### Community 2 - "evaluate_silent_devices"
Cohesion: 0.25
Nodes (3): evaluate_silent_devices(), _max_severity(), _compute_incident_severity()

### Community 3 - "frontend"
Cohesion: 0.04
Nodes (44): build, depends_on, environment, networks, ports, volumes, POSTGRES_DB, POSTGRES_PASSWORD_FILE (+36 more)

### Community 4 - "NormalizedEvent"
Cohesion: 0.08
Nodes (14): AlertConflictError, DeviceType, _event_matches_exclusions(), _match_r001(), _match_r004(), _match_r005(), _match_r006(), _match_r007() (+6 more)

### Community 5 - "outputs"
Cohesion: 0.06
Nodes (32): db, dummy, interval_sec, name, path, rate, read_from_tail, storage.type (+24 more)

### Community 6 - "outputs"
Cohesion: 0.06
Nodes (32): channels, db, dummy, event_data_as_map, interval_sec, name, rate, storage.type (+24 more)

### Community 7 - "Severity"
Cohesion: 0.09
Nodes (34): AlertStatus, AlertValidationError, builtin_rules(), _compute_group_key(), DetectionEngine, Rule, SuppressionRule, normalize_record() (+26 more)

### Community 8 - "create_agent_router"
Cohesion: 0.11
Nodes (10): AgentAPIError, create_agent_router(), _enforce_rate_limit(), enroll_device(), heartbeat(), renew_certificate(), EnrollRequest, EnrollResponse (+2 more)

### Community 9 - "normaliser.py"
Cohesion: 0.22
Nodes (15): DeadLetterRecord, _detect_host_mismatch(), _extract_event_time(), _lookup_userdata(), NormalisationError, _normalise_auditd(), _normalise_journald(), _normalise_windows() (+7 more)

### Community 10 - "DeviceOS"
Cohesion: 0.19
Nodes (13): create_agent_app(), _enroll_device(), _make_csr(), test_heartbeat_updates_last_seen_and_agent_version(), test_ingest_and_heartbeat_require_valid_non_revoked_cert(), test_ingest_validation_errors(), test_rate_limiting_returns_429_with_retry_after(), test_s03_ingest_binds_device_from_cert_and_flags_host_mismatch() (+5 more)

### Community 11 - "Storage"
Cohesion: 0.07
Nodes (4): _escape_like(), _sanitize_details(), _sanitize_value(), Storage

### Community 12 - "package.json"
Cohesion: 0.10
Nodes (23): dependencies, react@^19.0.0, react-dom@^19.0.0, devDependencies, @types/react@^19.0.0, @types/react-dom@^19.0.0, typescript@^5.7.2, vite@^6.0.3 (+15 more)

### Community 13 - "typing"
Cohesion: 0.11
Nodes (7): create_user(), create_app(), _LazyASGIApp, main(), _serve_dual(), test_cookie_secure_env_override_for_local_http(), test_server_serves_static_frontend_without_shadowing_v1()

### Community 14 - "types.ts"
Cohesion: 0.05
Nodes (74): ApiError, appendTenantParam(), request(), requestBlob(), CASE_STATUS_LABELS, CASE_STATUSES, PlaybookTab, AlertHistoryEntry (+66 more)

### Community 15 - "create_dashboard_router"
Cohesion: 0.06
Nodes (54): resolve_tenant_scope(), create_dashboard_router(), add_playbook_allowlist_endpoint(), approve_playbook_run_endpoint(), bulk_enable_sigma(), certin_audit_proof_endpoint(), certin_checklist_endpoint(), certin_report_endpoint() (+46 more)

### Community 16 - "notifier.py"
Cohesion: 0.12
Nodes (18): _notify_breach(), _build_channel_payload(), _callback_hmac_key(), decrypt_channel_secrets(), _deliver_via_transport(), dispatch_notification(), handle_telegram_ack_callback(), NotificationAuthError (+10 more)

### Community 17 - "baselines.py"
Cohesion: 0.17
Nodes (11): _build_anomaly_alert(), _compute_volume_stats(), _enrich_baseline(), evaluate_baselines(), _extract_proc_name(), list_enriched_baselines(), mark_baseline_expected(), _parse_hour_value() (+3 more)

### Community 18 - "_compile_condition"
Cohesion: 0.21
Nodes (18): _compile_condition(), consume(), parse_and(), parse_not(), parse_or(), parse_predicate(), _cmp(), _contains() (+10 more)

### Community 19 - "test_tenants_assets_intel.py"
Cohesion: 0.44
Nodes (9): _enroll_device(), _login(), _make_csr(), _mk_user(), _setup_clients(), test_f44_strict_tenant_isolation_and_mssp_metering(), test_f51_ioc_csv_stix_import_ttl_cache_and_ingest_alerting(), test_f52_threat_map_aggregation_and_demo_mode() (+1 more)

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
Cohesion: 0.33
Nodes (4): configure_intel_connector(), list_intel_connectors(), encrypt_api_key(), redact_connector()

### Community 24 - "Alert"
Cohesion: 0.10
Nodes (20): Alert, alert_tactic(), _build_entity_timeline(), build_incident_timeline(), _build_incident_title(), _describe_alert_step(), _entity_key(), extract_alert_entities() (+12 more)

### Community 25 - "compute_event_id"
Cohesion: 0.26
Nodes (8): compute_event_id(), _base_event(), test_clock_skew_flagging_and_utc_normalization(), test_compute_event_id_deterministic_and_utc_canonical(), test_invalid_enum_ip_and_schema_version_rejected(), test_truncation_and_flag_on_raw_and_message(), test_truncation_on_process_command_line_and_multibyte_utf8(), test_valid_linux_and_windows_events()

### Community 27 - "_make_event"
Cohesion: 0.47
Nodes (9): DeviceOS, _login(), _make_event(), _setup_env(), test_t09_alert_grouping_workflow_optimistic_locking_and_detail(), test_t10_stats_match_stored_events_and_alerts(), test_t11_and_s02_event_search_filters_cursor_pagination_and_plain_text_q(), test_t12_device_tokens_device_health_and_silent_device_alert() (+1 more)

### Community 28 - "test_incidents_entities_explain.py"
Cohesion: 0.15
Nodes (17): _decode_search_cursor(), _encode_search_cursor(), compute_audit_entry_hash(), _decode_event_cursor(), _encode_event_cursor(), _enroll_device(), _ingest_gzip(), _login() (+9 more)

### Community 29 - "create_dashboard_app"
Cohesion: 0.32
Nodes (7): RuleStatus, _ev(), _login(), _mk_user(), test_baselines_14_day_learning_anomalies_and_expected_suppression(), test_historical_rule_replay_and_exclusion_tuning(), test_sigma_import_single_multidoc_zip_bulk_enable_and_mitre_coverage()

### Community 30 - "auth.py"
Cohesion: 0.10
Nodes (18): _check_lockout(), _cookie_secure(), create_auth_router(), login(), logout(), _rate_limit(), verify_mfa(), ensure_user() (+10 more)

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
Cohesion: 0.12
Nodes (28): auto_flag_dpdp_breaches(), build_certin_checklist(), build_certin_summary(), build_dpdp_controls_matrix(), build_dpdp_inventory(), build_dpdp_summary(), build_ntp_clock_skew_summary(), _build_onboarding_snippets() (+20 more)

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

### Community 47 - "DashboardAPIError"
Cohesion: 0.05
Nodes (36): DashboardAPIError, add_case_note_endpoint(), add_rule_exclusion(), create_case_endpoint(), create_dpdp_consent_endpoint(), create_notification_rule_endpoint(), create_playbook_endpoint(), create_rule() (+28 more)

### Community 48 - "_normalize_utc"
Cohesion: 0.18
Nodes (13): _apply_exclusion_to_rule(), _build_fp_exclusion_suggestion(), calculate_sla_due(), CaseError, CaseValidationError, check_sla_breaches(), _collect_linked_alert_ids(), create_case_record() (+5 more)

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
Cohesion: 0.17
Nodes (9): error_payload(), request_id(), create_dashboard_app(), _handle_api_error(), _handle_validation_error(), _login(), _mk_user(), test_dsl_validation_injection_rejection_and_llm() (+1 more)

### Community 59 - "sigma.py"
Cohesion: 0.12
Nodes (25): build_mitre_coverage(), bulk_enable_sigma_rules(), _compile_field_expr(), _compile_field_value(), _compile_selection_block(), _compile_sigma_condition(), consume(), parse_and() (+17 more)

### Community 60 - "Timestamp"
Cohesion: 0.09
Nodes (24): AlertDrawer(), handleSaveCommentOrAssign(), loadDetail(), submitUpdate(), EntityDrawer(), eventsToTimeline(), ClickableEntityType, EntityDrawerContext (+16 more)

### Community 61 - ".persist_ingest_batch"
Cohesion: 0.06
Nodes (3): compute_device_status(), _sort_ts(), test_tenant_isolation_saved_searches_and_layouts()

### Community 62 - "CompliancePage.tsx"
Cohesion: 0.08
Nodes (22): CasesPage(), handleAddNote(), handleApplyExclusion(), handleCreateCase(), handleGenerateReport(), handleUpdateCase(), openCase(), CertinTab() (+14 more)

### Community 63 - "test_compliance_and_health.py"
Cohesion: 0.37
Nodes (10): UserRole, _enroll_device(), _login(), _make_csr(), _mk_user(), _setup_apps(), test_f41_dpdp_personal_data_severity_boost_breach_workflow_consents_and_export(), test_f42_certin_countdown_report_checklist_ntp_and_audit_hash_chain_tamper() (+2 more)

### Community 64 - "ContextPage.tsx"
Cohesion: 0.11
Nodes (10): AssetsTab(), ContextPage(), ContextTab, projectLonLat(), ThreatIntelTab(), ThreatMapTab(), IntelConnectorRecord, IOCRecord (+2 more)

### Community 65 - "OverviewPage.tsx"
Cohesion: 0.15
Nodes (24): EventsChart(), SeverityBadge(), SeverityIcon(), AlertStatusBadge(), AlertsPage(), DEFAULT_PERSONA_WIDGETS, defaultWidgetConfig(), mergeSavedWidgets() (+16 more)

### Community 66 - "ca.py"
Cohesion: 0.11
Nodes (14): CertificateError, CertificateVerificationError, InvalidCSRError, _sample_event(), _b64_cert(), _dash_login(), _gzip_json(), _make_rsa_csr() (+6 more)

### Community 67 - "nl_search.py"
Cohesion: 0.06
Nodes (29): _add_filter(), _coerce_bool(), execute_dsl_search(), _extract_time_range(), _format_dsl_val(), _match_geo_filter(), NLTranslationError, QueryDSL (+21 more)

### Community 68 - "test_playbooks_cases_notifications.py"
Cohesion: 0.21
Nodes (8): playbook_matches_trigger(), _login(), _mk_user(), _seed_alert_and_incident(), test_cases_sla_breach_notification_fp_exclusion_and_reports(), _transport(), test_notifications_throttling_telegram_ack_rbac_and_tenant_isolation(), test_playbook_allowlist_dry_run_approval_and_rollback()

### Community 69 - "crypto_enroll.go"
Cohesion: 0.12
Nodes (3): enrollRequest, enrollResponse, renewRequest

### Community 70 - "explainer.py"
Cohesion: 0.19
Nodes (10): _call_local_llm(), explain_alert(), explain_incident(), _parse_llm_json(), _redact_event_preview(), redact_payload(), redact_text(), _static_alert_explanation() (+2 more)

### Community 71 - "Any"
Cohesion: 0.10
Nodes (8): AbuseIPDBConnector, AlienVaultOTXConnector, build_threat_map(), _extract_event_indicators(), GeoResolver, IntelConnector, MISPConnector, VirusTotalConnector

### Community 72 - "DeviceContext"
Cohesion: 0.11
Nodes (9): Conventions, ingest_events(), DetectionResult, DeviceContext, evaluate_heartbeat_silence(), replay_rule(), summarize_replay(), IntelMatcher (+1 more)

### Community 73 - "execute_dsl_search"
Cohesion: 0.33
Nodes (5): create_saved_search_endpoint(), dsl_search_endpoint(), list_saved_searches_endpoint(), nl_search_endpoint(), render_dsl_text()

### Community 74 - "WindowsEventRecord"
Cohesion: 0.17
Nodes (11): buildSummaryMessage(), parseWindowsEventXML(), TestParseWindowsEventXMLFormats(), evtClose(), evtRenderXML(), latestChannelRecordID(), pollWindowsChannel(), ChannelPoller (+3 more)

### Community 75 - "InternalCA"
Cohesion: 0.15
Nodes (5): InternalCA, IssuedCertificate, _signing_hash(), create_agent_server_app(), test_s03_csr_subject_and_san_ignored_and_cert_identity_enforced()

### Community 76 - "Hybrid SIEM Dashboard (v1 MVP)"
Cohesion: 0.33
Nodes (5): Agent Setup, Docker Compose Stack, Hybrid SIEM Dashboard (v1 MVP + v2 SOC & India Compliance), Local Setup & Run, Test & Verification Commands

### Community 77 - "parse_iocs_csv"
Cohesion: 0.22
Nodes (5): import_assets(), import_intel(), parse_assets_csv(), parse_iocs_csv(), parse_stix_bundle()

### Community 79 - "test_auth.py"
Cohesion: 0.24
Nodes (9): require_roles(), _login_with_mfa(), _setup_app(), test_account_lockout_after_5_failed_logins_and_mfa_expiry(), test_cookie_flags_hashed_storage_and_logout(), test_session_idle_30m_and_max_8h_expiration(), test_surface_separation_between_dashboard_and_agent_apps(), test_t13_mfa_required_and_rbac_matrix() (+1 more)

### Community 80 - "Config"
Cohesion: 0.33
Nodes (12): defaultConfig(), loadConfig(), resolveAgentPath(), buildHTTPClient(), certPaths(), enrollDevice(), ensureEnrolled(), generateECKeyAndCSR() (+4 more)

### Community 81 - "replay_historical_rule"
Cohesion: 0.40
Nodes (4): get_stats(), replay_historical_rule(), search_events(), _parse_utc_param()

### Community 83 - "event_xml.go"
Cohesion: 0.24
Nodes (5): rawUserDataNode, rawXMLEvent, WindowsProviderMeta, WindowsSystemMeta, WindowsTimeMeta

### Community 84 - "require_client_cert"
Cohesion: 0.29
Nodes (4): require_client_cert(), _parse_client_cert(), VerifiedClientCert, verify_client_cert()

### Community 86 - "_read_json_array_body"
Cohesion: 0.27
Nodes (6): _handle_api_error(), _handle_validation_error(), _error_payload(), extract_client_cert(), _read_json_array_body(), _request_id()

### Community 87 - "test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history"
Cohesion: 0.28
Nodes (3): _make_csr(), test_storage_seeding_ca_persistence_and_invalid_csr(), test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history()

### Community 89 - "newForwarder"
Cohesion: 0.60
Nodes (5): newForwarder(), stateFilePath(), TestForwarderEnrollIngestHeartbeatAndBookmarks(), main(), loadState()

## Knowledge Gaps
- **2 isolated node(s):** `siem-forwarder`, `hybrid-siem`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 746 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **12 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Storage` connect `Storage` to `test_opensearch_adapter_and_pipeline_worker`, `evaluate_silent_devices`, `NormalizedEvent`, `create_agent_router`, `DeviceOS`, `typing`, `create_dashboard_router`, `notifier.py`, `baselines.py`, `test_tenants_assets_intel.py`, `dashboard_api.py`, `Alert`, `_format_utc_iso`, `_make_event`, `test_incidents_entities_explain.py`, `create_dashboard_app`, `auth.py`, `_normalize_utc`, `_normalize_utc`, `test_nl_search_and_layouts.py`, `sigma.py`, `.persist_ingest_batch`, `test_compliance_and_health.py`, `ca.py`, `nl_search.py`, `test_playbooks_cases_notifications.py`, `explainer.py`, `Any`, `DeviceContext`, `InternalCA`, `test_auth.py`, `require_client_cert`, `test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history`, `.get_retention_policy`, `.__init__`?**
  _High betweenness centrality (0.116) - this node is a cross-community bridge._
- **Are the 75 inferred relationships involving `Storage` (e.g. with `Conventions` and `PipelineWorker`) actually correct?**
  _`Storage` has 75 INFERRED edges - model-reasoned connections that need verification._
- **What connects `siem-forwarder`, `hybrid-siem` to the rest of the system?**
  _2 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `App.tsx` be split into smaller, more focused modules?**
  _Cohesion score 0.07402031930333818 - nodes in this community are weakly interconnected._
- **Why does `create_dashboard_router()` connect `create_dashboard_router` to `NormalizedEvent`, `Severity`, `Storage`, `notifier.py`, `baselines.py`, `dashboard_api.py`, `redact_connector`, `Alert`, `_make_event`, `create_dashboard_app`, `auth.py`, `_normalize_utc`, `DashboardAPIError`, `_normalize_utc`, `test_nl_search_and_layouts.py`, `sigma.py`, `.persist_ingest_batch`, `nl_search.py`, `explainer.py`, `Any`, `DeviceContext`, `execute_dsl_search`, `parse_iocs_csv`, `test_auth.py`, `replay_historical_rule`?**
  _High betweenness centrality (0.039) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `create_dashboard_router()` (e.g. with `_bind_runtime()` and `IncidentOperationError`) actually correct?**
  _`create_dashboard_router()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Should `test_opensearch_adapter_and_pipeline_worker` be split into smaller, more focused modules?**
  _Cohesion score 0.07342995169082125 - nodes in this community are weakly interconnected._