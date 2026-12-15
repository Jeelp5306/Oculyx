# Graph Report - siem dashboard  (2026-12-15)

## Corpus Check
- 112 files · ~152,396 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 6 file(s) not represented in the graph (top: (none) 2, .rules 1, .db-shm 1)

## Summary
- 2124 nodes · 6711 edges · 101 communities (85 shown, 16 thin omitted)
- Extraction: 90% EXTRACTED · 10% INFERRED · 0% AMBIGUOUS · INFERRED: 694 edges (avg confidence: 0.9)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `e5f34adc`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- App.tsx
- test_opensearch_adapter_and_pipeline_worker
- DeviceType
- frontend
- storage.py
- outputs
- outputs
- DetectionEngine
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
- SkeletonRows
- redact_connector
- Alert
- compute_event_id
- _format_utc_iso
- _make_event
- test_incidents_entities_explain.py
- create_dashboard_app
- auth.py
- DetectionPanels.tsx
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
- LogExplorerPage.tsx
- .persist_ingest_batch
- CompliancePage.tsx
- test_compliance_and_health.py
- ContextPage.tsx
- OverviewPage.tsx
- ca.py
- nl_search.py
- test_playbooks_cases_notifications.py
- crypto_enroll.go
- Severity
- Any
- NormalizedEvent
- execute_dsl_search
- WindowsEventRecord
- test_e2e_v1.py
- Hybrid SIEM Dashboard (v1 MVP)
- parse_iocs_csv
- _normalize_utc
- Rule
- Config
- replay_historical_rule
- event_xml.go
- upsert_channel
- ForwarderState
- _read_json_array_body
- QueryFilter
- winevt_windows.go
- newForwarder
- Any
- PipelineWorker
- siem-forwarder
- execute_dsl_search
- SlidingWindowRateLimiter
- ._apply_safety_limits_and_flags
- BaseModel
- _serve_case_report
- _patch_dpdp_consent
- check_case_sla_endpoint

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
- `Conventions` --references--> `Storage`  [INFERRED]
  AGENTS.md → siem/storage.py
- `Repository Layout` --references--> `InMemoryTopicBus`  [INFERRED]
  README.md → siem/adapters.py
- `Repository Layout` --references--> `OpenSearchAdapter`  [INFERRED]
  README.md → siem/adapters.py
- `Repository Layout` --references--> `PipelineWorker`  [INFERRED]
  README.md → siem/adapters.py
- `Conventions` --references--> `DetectionEngine`  [INFERRED]
  AGENTS.md → siem/detection.py

## Import Cycles
- None detected.

## Communities (101 total, 16 thin omitted)

### Community 0 - "App.tsx"
Cohesion: 0.07
Nodes (31): setActiveTenantId(), setCsrfToken(), setUnauthorizedHandler(), App(), handleLogout(), handleTenantChange(), onKeyDown(), EMPTY_LOG_FILTERS (+23 more)

### Community 1 - "test_opensearch_adapter_and_pipeline_worker"
Cohesion: 0.15
Nodes (5): InMemoryTopicBus, OpenSearchAdapter, StorageUnavailableError, test_opensearch_adapter_and_pipeline_worker(), _fail_persist()

### Community 2 - "DeviceType"
Cohesion: 0.17
Nodes (5): evaluate_silent_devices(), AlertConflictError, AlertStatus, AlertValidationError, DeviceType

### Community 3 - "frontend"
Cohesion: 0.04
Nodes (44): build, depends_on, environment, networks, ports, volumes, POSTGRES_DB, POSTGRES_PASSWORD_FILE (+36 more)

### Community 4 - "storage.py"
Cohesion: 0.12
Nodes (9): _decode_search_cursor(), _encode_search_cursor(), hash_password(), LoginRequest, MFARequest, _get_fernet(), compute_audit_entry_hash(), _decode_event_cursor() (+1 more)

### Community 5 - "outputs"
Cohesion: 0.06
Nodes (32): db, dummy, interval_sec, name, path, rate, read_from_tail, storage.type (+24 more)

### Community 6 - "outputs"
Cohesion: 0.06
Nodes (32): channels, db, dummy, event_data_as_map, interval_sec, name, rate, storage.type (+24 more)

### Community 7 - "DetectionEngine"
Cohesion: 0.23
Nodes (16): Repository Layout, DetectionEngine, Category, ProcessInfo, _make_event(), test_a01_r001_windows_audit_log_cleared(), test_a02_t08_r002_threshold_case_insensitive_and_window(), test_a03_r003_failed_logins_followed_by_success() (+8 more)

### Community 8 - "create_agent_router"
Cohesion: 0.20
Nodes (9): AgentAPIError, create_agent_router(), _enforce_rate_limit(), enroll_device(), heartbeat(), ingest_events(), renew_certificate(), EnrollResponse (+1 more)

### Community 9 - "normaliser.py"
Cohesion: 0.30
Nodes (12): _detect_host_mismatch(), _extract_event_time(), _lookup_userdata(), NormalisationError, _normalise_auditd(), _normalise_journald(), _normalise_windows(), _parse_timestamp() (+4 more)

### Community 10 - "DeviceOS"
Cohesion: 0.13
Nodes (18): create_agent_app(), InternalCA, IssuedCertificate, _signing_hash(), DeviceOS, test_s03_csr_subject_and_san_ignored_and_cert_identity_enforced(), test_t12_device_tokens_device_health_and_silent_device_alert(), _enroll_device() (+10 more)

### Community 12 - "package.json"
Cohesion: 0.10
Nodes (23): dependencies, react@^19.0.0, react-dom@^19.0.0, devDependencies, @types/react@^19.0.0, @types/react-dom@^19.0.0, typescript@^5.7.2, vite@^6.0.3 (+15 more)

### Community 13 - "typing"
Cohesion: 0.09
Nodes (9): OpenSearchConfig, create_user(), create_agent_server_app(), create_app(), _LazyASGIApp, main(), _serve_dual(), test_cookie_secure_env_override_for_local_http() (+1 more)

### Community 14 - "types.ts"
Cohesion: 0.05
Nodes (72): ApiError, appendTenantParam(), request(), requestBlob(), CASE_STATUS_LABELS, CASE_STATUSES, PlaybookTab, AlertDetail (+64 more)

### Community 15 - "create_dashboard_router"
Cohesion: 0.07
Nodes (47): resolve_tenant_scope(), create_dashboard_router(), bulk_enable_sigma(), certin_audit_proof_endpoint(), certin_checklist_endpoint(), certin_report_endpoint(), certin_summary_endpoint(), create_asset() (+39 more)

### Community 16 - "notifier.py"
Cohesion: 0.12
Nodes (14): decrypt_api_key(), _build_channel_payload(), _callback_hmac_key(), decrypt_channel_secrets(), dispatch_notification(), handle_telegram_ack_callback(), NotificationAuthError, NotificationError (+6 more)

### Community 17 - "baselines.py"
Cohesion: 0.24
Nodes (9): _build_anomaly_alert(), _compute_volume_stats(), _enrich_baseline(), evaluate_baselines(), _extract_proc_name(), list_enriched_baselines(), mark_baseline_expected(), _parse_hour_value() (+1 more)

### Community 18 - "_compile_condition"
Cohesion: 0.26
Nodes (18): _compile_condition(), consume(), parse_and(), parse_not(), parse_or(), parse_predicate(), _cmp(), _contains() (+10 more)

### Community 19 - "test_tenants_assets_intel.py"
Cohesion: 0.21
Nodes (11): IntelMatcher, TTLCache, _enroll_device(), _login(), _make_csr(), _mk_user(), _setup_clients(), test_f44_strict_tenant_isolation_and_mssp_metering() (+3 more)

### Community 20 - "dashboard_api.py"
Cohesion: 0.05
Nodes (59): AlertUpdateRequest, AssetCreateRequest, AssetUpdateRequest, BaselineEvaluateRequest, BaselineExpectedRequest, CaseCreateRequest, CaseNoteRequest, CaseReportRequest (+51 more)

### Community 21 - "compilerOptions"
Cohesion: 0.11
Nodes (17): compilerOptions, allowImportingTsExtensions, isolatedModules, jsx, lib, module, moduleResolution, noEmit (+9 more)

### Community 22 - "SkeletonRows"
Cohesion: 0.10
Nodes (20): LoginScreen(), DrishtiMark(), NavItem, OPERATIONS_NAV, PRIMARY_NAV, Sidebar(), SkeletonRows(), AuditPage() (+12 more)

### Community 23 - "redact_connector"
Cohesion: 0.33
Nodes (4): configure_intel_connector(), list_intel_connectors(), encrypt_api_key(), redact_connector()

### Community 24 - "Alert"
Cohesion: 0.07
Nodes (29): Alert, _call_local_llm(), explain_alert(), explain_incident(), _parse_llm_json(), _redact_event_preview(), redact_payload(), redact_text() (+21 more)

### Community 25 - "compute_event_id"
Cohesion: 0.18
Nodes (8): compute_event_id(), _base_event(), test_clock_skew_flagging_and_utc_normalization(), test_compute_event_id_deterministic_and_utc_canonical(), test_invalid_enum_ip_and_schema_version_rejected(), test_truncation_and_flag_on_raw_and_message(), test_truncation_on_process_command_line_and_multibyte_utf8(), test_valid_linux_and_windows_events()

### Community 26 - "_format_utc_iso"
Cohesion: 0.08
Nodes (5): _format_utc_iso(), compute_device_status(), _sanitize_details(), _sanitize_value(), _utc_now()

### Community 27 - "_make_event"
Cohesion: 0.47
Nodes (7): _login(), _make_event(), _setup_env(), test_t09_alert_grouping_workflow_optimistic_locking_and_detail(), test_t10_stats_match_stored_events_and_alerts(), test_t11_and_s02_event_search_filters_cursor_pagination_and_plain_text_q(), test_t16_custom_rules_crud_replay_and_audit()

### Community 28 - "test_incidents_entities_explain.py"
Cohesion: 0.23
Nodes (13): DeviceInfo, _enroll_device(), _ingest_gzip(), _login(), _make_csr(), _mk_user(), _setup(), test_50_attack_chain_alerts_merge_into_one_incident_with_ordered_story() (+5 more)

### Community 29 - "create_dashboard_app"
Cohesion: 0.36
Nodes (7): RuleStatus, _ev(), _login(), _mk_user(), test_baselines_14_day_learning_anomalies_and_expected_suppression(), test_historical_rule_replay_and_exclusion_tuning(), test_sigma_import_single_multidoc_zip_bulk_enable_and_mitre_coverage()

### Community 30 - "auth.py"
Cohesion: 0.08
Nodes (25): Conventions, _check_lockout(), _cookie_secure(), create_auth_router(), login(), logout(), _rate_limit(), verify_mfa() (+17 more)

### Community 31 - "DetectionPanels.tsx"
Cohesion: 0.08
Nodes (19): normalizeEntityType(), BaselinesPanel(), MitreHeatmapPanel(), handleExportJson(), RuleReplayPanel(), SigmaImporterPanel(), DetectionTab, RulesPage() (+11 more)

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
Cohesion: 0.06
Nodes (33): DashboardAPIError, add_case_note_endpoint(), add_playbook_allowlist_endpoint(), add_rule_exclusion(), approve_playbook_run_endpoint(), create_case_endpoint(), create_dpdp_consent_endpoint(), create_notification_rule_endpoint() (+25 more)

### Community 48 - "_normalize_utc"
Cohesion: 0.13
Nodes (16): _apply_exclusion_to_rule(), _build_fp_exclusion_suggestion(), calculate_sla_due(), CaseError, CaseValidationError, check_sla_breaches(), _collect_linked_alert_ids(), create_case_record() (+8 more)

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
Nodes (12): error_payload(), request_id(), create_dashboard_app(), _handle_api_error(), _handle_validation_error(), _ev(), _login(), _mk_user() (+4 more)

### Community 59 - "sigma.py"
Cohesion: 0.12
Nodes (25): build_mitre_coverage(), bulk_enable_sigma_rules(), _compile_field_expr(), _compile_field_value(), _compile_selection_block(), _compile_sigma_condition(), consume(), parse_and() (+17 more)

### Community 60 - "LogExplorerPage.tsx"
Cohesion: 0.08
Nodes (41): api, AlertDrawer(), handleSaveCommentOrAssign(), loadDetail(), submitUpdate(), EntityDrawer(), eventsToTimeline(), EntityLink() (+33 more)

### Community 61 - ".persist_ingest_batch"
Cohesion: 0.07
Nodes (4): _sort_ts(), _make_csr(), test_storage_seeding_ca_persistence_and_invalid_csr(), test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history()

### Community 62 - "CompliancePage.tsx"
Cohesion: 0.06
Nodes (25): DeviceStatusBadge(), CasesPage(), handleAddNote(), handleApplyExclusion(), handleCreateCase(), handleGenerateReport(), handleUpdateCase(), openCase() (+17 more)

### Community 63 - "test_compliance_and_health.py"
Cohesion: 0.37
Nodes (10): UserRole, _enroll_device(), _login(), _make_csr(), _mk_user(), _setup_apps(), test_f41_dpdp_personal_data_severity_boost_breach_workflow_consents_and_export(), test_f42_certin_countdown_report_checklist_ntp_and_audit_hash_chain_tamper() (+2 more)

### Community 64 - "ContextPage.tsx"
Cohesion: 0.11
Nodes (10): AssetsTab(), ContextPage(), ContextTab, projectLonLat(), ThreatIntelTab(), ThreatMapTab(), IntelConnectorRecord, IOCRecord (+2 more)

### Community 65 - "OverviewPage.tsx"
Cohesion: 0.16
Nodes (18): EventsChart(), Timestamp(), TopBar(), DEFAULT_PERSONA_WIDGETS, defaultWidgetConfig(), mergeSavedWidgets(), OverviewPage(), handleRunPinned() (+10 more)

### Community 66 - "ca.py"
Cohesion: 0.10
Nodes (7): CertificateError, CertificateVerificationError, InvalidCSRError, _parse_client_cert(), VerifiedClientCert, verify_client_cert(), test_f44_sqlite_migration_adds_tenant_id_to_legacy_db()

### Community 67 - "nl_search.py"
Cohesion: 0.20
Nodes (8): _add_filter(), _extract_time_range(), _format_dsl_val(), NLTranslationError, QueryDSL, translate_nl_search(), translate_nl_to_dsl(), _translate_via_llm()

### Community 68 - "test_playbooks_cases_notifications.py"
Cohesion: 0.25
Nodes (7): _login(), _mk_user(), _seed_alert_and_incident(), test_cases_sla_breach_notification_fp_exclusion_and_reports(), _transport(), test_notifications_throttling_telegram_ack_rbac_and_tenant_isolation(), test_playbook_allowlist_dry_run_approval_and_rollback()

### Community 69 - "crypto_enroll.go"
Cohesion: 0.14
Nodes (3): enrollRequest, enrollResponse, renewRequest

### Community 70 - "Severity"
Cohesion: 0.17
Nodes (15): DeadLetterRecord, normalize_batch(), normalize_record(), Action, Severity, _sample_event(), test_auditd_normalisation(), test_device_identity_never_trusted_from_payload_and_flags_mismatch() (+7 more)

### Community 71 - "Any"
Cohesion: 0.12
Nodes (6): AbuseIPDBConnector, AlienVaultOTXConnector, build_threat_map(), IntelConnector, MISPConnector, VirusTotalConnector

### Community 72 - "NormalizedEvent"
Cohesion: 0.09
Nodes (18): adjust_severity_for_asset(), _compute_group_key(), DetectionResult, DeviceContext, escalate_crown_jewel(), evaluate_heartbeat_silence(), _event_matches_exclusions(), _match_r001() (+10 more)

### Community 73 - "execute_dsl_search"
Cohesion: 0.33
Nodes (5): create_saved_search_endpoint(), dsl_search_endpoint(), list_saved_searches_endpoint(), nl_search_endpoint(), render_dsl_text()

### Community 74 - "WindowsEventRecord"
Cohesion: 0.31
Nodes (4): ChannelPoller, fakePoller, WindowsEventRecord, winEventLogPoller

### Community 75 - "test_e2e_v1.py"
Cohesion: 0.24
Nodes (11): KafkaConfig, _b64_cert(), _dash_login(), _gzip_json(), _make_rsa_csr(), _mint_and_enroll(), _setup_dual_stack(), test_e2e_attack_scenarios_a01_through_a07() (+3 more)

### Community 76 - "Hybrid SIEM Dashboard (v1 MVP)"
Cohesion: 0.33
Nodes (5): Agent Setup, Docker Compose Stack, Hybrid SIEM Dashboard (v1 MVP + v2 SOC & India Compliance), Local Setup & Run, Test & Verification Commands

### Community 77 - "parse_iocs_csv"
Cohesion: 0.22
Nodes (5): import_assets(), import_intel(), parse_assets_csv(), parse_iocs_csv(), parse_stix_bundle()

### Community 79 - "Rule"
Cohesion: 0.21
Nodes (3): builtin_rules(), Rule, test_builtin_rules_have_expected_attack_v19_mappings()

### Community 80 - "Config"
Cohesion: 0.30
Nodes (12): defaultConfig(), loadConfig(), resolveAgentPath(), buildHTTPClient(), certPaths(), enrollDevice(), ensureEnrolled(), generateECKeyAndCSR() (+4 more)

### Community 81 - "replay_historical_rule"
Cohesion: 0.40
Nodes (4): get_stats(), replay_historical_rule(), search_events(), _parse_utc_param()

### Community 83 - "event_xml.go"
Cohesion: 0.21
Nodes (7): buildSummaryMessage(), parseWindowsEventXML(), rawUserDataNode, rawXMLEvent, WindowsProviderMeta, WindowsSystemMeta, WindowsTimeMeta

### Community 84 - "upsert_channel"
Cohesion: 0.24
Nodes (7): create_notification_channel_endpoint(), list_notification_channels_endpoint(), update_notification_channel_endpoint(), _deliver_via_transport(), redact_channel(), split_channel_secrets(), upsert_channel()

### Community 86 - "_read_json_array_body"
Cohesion: 0.27
Nodes (6): _handle_api_error(), _handle_validation_error(), _error_payload(), extract_client_cert(), _request_id(), require_client_cert()

### Community 88 - "winevt_windows.go"
Cohesion: 0.43
Nodes (5): TestLiveWindowsEventLogProbe(), evtClose(), evtRenderXML(), latestChannelRecordID(), pollWindowsChannel()

### Community 89 - "newForwarder"
Cohesion: 0.32
Nodes (7): newForwarder(), stateFilePath(), TestForwarderEnrollIngestHeartbeatAndBookmarks(), TestParseWindowsEventXMLFormats(), main(), resolveDefaultConfigPath(), loadState()

### Community 91 - "PipelineWorker"
Cohesion: 0.32
Nodes (3): KafkaEnvelope, PipelineResult, PipelineWorker

### Community 93 - "execute_dsl_search"
Cohesion: 0.36
Nodes (3): GeoResolver, execute_dsl_search(), _match_geo_filter()

### Community 98 - "_serve_case_report"
Cohesion: 0.67
Nodes (3): get_case_report_endpoint(), post_case_report_endpoint(), _serve_case_report()

### Community 99 - "_patch_dpdp_consent"
Cohesion: 0.67
Nodes (3): _patch_dpdp_consent(), update_dpdp_consent_body_endpoint(), update_dpdp_consent_endpoint()

## Knowledge Gaps
- **2 isolated node(s):** `hybrid-siem`, `siem-forwarder`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 749 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **16 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Storage` connect `Storage` to `test_opensearch_adapter_and_pipeline_worker`, `DeviceType`, `storage.py`, `create_agent_router`, `DeviceOS`, `typing`, `create_dashboard_router`, `notifier.py`, `baselines.py`, `test_tenants_assets_intel.py`, `dashboard_api.py`, `Alert`, `_format_utc_iso`, `_make_event`, `test_incidents_entities_explain.py`, `create_dashboard_app`, `auth.py`, `_normalize_utc`, `_normalize_utc`, `test_nl_search_and_layouts.py`, `sigma.py`, `.persist_ingest_batch`, `test_compliance_and_health.py`, `ca.py`, `nl_search.py`, `test_playbooks_cases_notifications.py`, `Any`, `NormalizedEvent`, `test_e2e_v1.py`, `upsert_channel`, `_read_json_array_body`, `PipelineWorker`, `execute_dsl_search`?**
  _High betweenness centrality (0.144) - this node is a cross-community bridge._
- **Are the 75 inferred relationships involving `Storage` (e.g. with `Conventions` and `PipelineWorker`) actually correct?**
  _`Storage` has 75 INFERRED edges - model-reasoned connections that need verification._
- **What connects `hybrid-siem`, `siem-forwarder` to the rest of the system?**
  _2 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `App.tsx` be split into smaller, more focused modules?**
  _Cohesion score 0.06868686868686869 - nodes in this community are weakly interconnected._
- **Why does `create_dashboard_router()` connect `create_dashboard_router` to `DeviceType`, `DeviceOS`, `Storage`, `notifier.py`, `baselines.py`, `dashboard_api.py`, `redact_connector`, `Alert`, `_format_utc_iso`, `create_dashboard_app`, `auth.py`, `_normalize_utc`, `DashboardAPIError`, `_normalize_utc`, `test_nl_search_and_layouts.py`, `sigma.py`, `nl_search.py`, `Any`, `NormalizedEvent`, `execute_dsl_search`, `parse_iocs_csv`, `Rule`, `replay_historical_rule`, `upsert_channel`, `execute_dsl_search`, `_serve_case_report`, `_patch_dpdp_consent`, `check_case_sla_endpoint`?**
  _High betweenness centrality (0.065) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `create_dashboard_router()` (e.g. with `_bind_runtime()` and `IncidentOperationError`) actually correct?**
  _`create_dashboard_router()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Should `frontend` be split into smaller, more focused modules?**
  _Cohesion score 0.044444444444444446 - nodes in this community are weakly interconnected._