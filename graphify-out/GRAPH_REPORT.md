# Graph Report - siem dashboard  (2026-12-15)

## Corpus Check
- 112 files · ~154,130 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 6 file(s) not represented in the graph (top: (none) 2, .rules 1, .db-shm 1)

## Summary
- 2137 nodes · 6749 edges · 91 communities (79 shown, 12 thin omitted)
- Extraction: 90% EXTRACTED · 10% INFERRED · 0% AMBIGUOUS · INFERRED: 694 edges (avg confidence: 0.9)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `16221a11`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- App.tsx
- test_opensearch_adapter_and_pipeline_worker
- playbooks.py
- frontend
- Conventions
- outputs
- outputs
- DetectionEngine
- create_agent_router
- Severity
- create_agent_app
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
- verify_client_cert
- redact_connector
- Alert
- compute_event_id
- _format_utc_iso
- DashboardAPIError
- SigmaImporterPanel
- test_auth.py
- InternalCA
- LogExplorerPage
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
- replay_historical_rule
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
- IncidentsPage.tsx
- .persist_ingest_batch
- SkeletonRows
- test_compliance_and_health.py
- ca.py
- OverviewPage.tsx
- ca.py
- nl_search.py
- create_dashboard_app
- crypto_enroll.go
- parse_iocs_csv
- Any
- NormalizedEvent
- StorageUnavailableError
- WindowsEventRecord
- test_e2e_v1.py
- Hybrid SIEM Dashboard (v1 MVP)
- UserRole
- render_dsl_text
- _error_payload
- Config
- ._apply_safety_limits_and_flags
- event_xml.go
- _patch_dpdp_consent
- ForwarderState
- .get_tenant
- winevt_windows.go
- newForwarder
- siem-forwarder
- storage.py

## God Nodes (most connected - your core abstractions)
1. `Storage` - 321 edges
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
- `Conventions` --references--> `IntelMatcher`  [INFERRED]
  AGENTS.md → siem/intel.py
- `Conventions` --references--> `TTLCache`  [INFERRED]
  AGENTS.md → siem/intel.py
- `Conventions` --references--> `GeoResolver`  [INFERRED]
  AGENTS.md → siem/intel.py

## Import Cycles
- None detected.

## Communities (91 total, 12 thin omitted)

### Community 0 - "App.tsx"
Cohesion: 0.07
Nodes (35): setActiveTenantId(), setCsrfToken(), setUnauthorizedHandler(), App(), handleLogout(), handleTenantChange(), onKeyDown(), EMPTY_LOG_FILTERS (+27 more)

### Community 1 - "test_opensearch_adapter_and_pipeline_worker"
Cohesion: 0.07
Nodes (11): Repository Layout, InMemoryTopicBus, KafkaConfig, KafkaEnvelope, OpenSearchAdapter, OpenSearchConfig, PipelineResult, PipelineWorker (+3 more)

### Community 2 - "playbooks.py"
Cohesion: 0.11
Nodes (18): approve_playbook_run(), check_safety_allowlist(), create_or_update_playbook(), _execute_steps(), _infer_target_type(), _is_rfc5737_doc_ip(), _normalize_user_token(), playbook_matches_trigger() (+10 more)

### Community 3 - "frontend"
Cohesion: 0.04
Nodes (44): build, depends_on, environment, networks, ports, volumes, POSTGRES_DB, POSTGRES_PASSWORD_FILE (+36 more)

### Community 4 - "Conventions"
Cohesion: 0.12
Nodes (13): Conventions, _cookie_secure(), create_auth_router(), login(), logout(), _rate_limit(), verify_mfa(), require_csrf() (+5 more)

### Community 5 - "outputs"
Cohesion: 0.06
Nodes (32): db, dummy, interval_sec, name, path, rate, read_from_tail, storage.type (+24 more)

### Community 6 - "outputs"
Cohesion: 0.06
Nodes (32): channels, db, dummy, event_data_as_map, interval_sec, name, rate, storage.type (+24 more)

### Community 7 - "DetectionEngine"
Cohesion: 0.15
Nodes (21): AlertConflictError, AlertStatus, AlertValidationError, DeviceType, Action, Category, GroupInfo, ProcessInfo (+13 more)

### Community 8 - "create_agent_router"
Cohesion: 0.12
Nodes (12): AgentAPIError, create_agent_router(), _enforce_rate_limit(), enroll_device(), heartbeat(), ingest_events(), renew_certificate(), EnrollResponse (+4 more)

### Community 9 - "Severity"
Cohesion: 0.14
Nodes (25): DeadLetterRecord, _detect_host_mismatch(), _extract_event_time(), _lookup_userdata(), NormalisationError, _normalise_auditd(), _normalise_journald(), _normalise_windows() (+17 more)

### Community 10 - "create_agent_app"
Cohesion: 0.23
Nodes (11): create_agent_app(), _enroll_device(), _make_csr(), test_heartbeat_updates_last_seen_and_agent_version(), test_ingest_and_heartbeat_require_valid_non_revoked_cert(), test_ingest_validation_errors(), test_rate_limiting_returns_429_with_retry_after(), test_s03_ingest_binds_device_from_cert_and_flags_host_mismatch() (+3 more)

### Community 12 - "package.json"
Cohesion: 0.10
Nodes (23): dependencies, react@^19.0.0, react-dom@^19.0.0, devDependencies, @types/react@^19.0.0, @types/react-dom@^19.0.0, typescript@^5.7.2, vite@^6.0.3 (+15 more)

### Community 13 - "typing"
Cohesion: 0.10
Nodes (10): _bootstrap_admin_if_needed(), create_agent_server_app(), create_app(), _LazyASGIApp, main(), _open_browser_when_ready(), _serve_dual(), test_cookie_secure_env_override_for_local_http() (+2 more)

### Community 14 - "types.ts"
Cohesion: 0.04
Nodes (93): ApiError, appendTenantParam(), request(), requestBlob(), CASE_STATUS_LABELS, CASE_STATUSES, ALLOWED_DSL_FIELDS, ALLOWED_DSL_OPS (+85 more)

### Community 15 - "create_dashboard_router"
Cohesion: 0.06
Nodes (52): resolve_tenant_scope(), create_dashboard_router(), add_case_note_endpoint(), approve_playbook_run_endpoint(), bulk_enable_sigma(), certin_audit_proof_endpoint(), certin_checklist_endpoint(), certin_summary_endpoint() (+44 more)

### Community 16 - "notifier.py"
Cohesion: 0.11
Nodes (20): _notify_breach(), decrypt_api_key(), encrypt_api_key(), _build_channel_payload(), _callback_hmac_key(), decrypt_channel_secrets(), _deliver_via_transport(), dispatch_notification() (+12 more)

### Community 17 - "baselines.py"
Cohesion: 0.23
Nodes (9): _build_anomaly_alert(), _compute_volume_stats(), _enrich_baseline(), evaluate_baselines(), _extract_proc_name(), list_enriched_baselines(), mark_baseline_expected(), _parse_hour_value() (+1 more)

### Community 18 - "_compile_condition"
Cohesion: 0.21
Nodes (18): _compile_condition(), consume(), parse_and(), parse_not(), parse_or(), parse_predicate(), _cmp(), _contains() (+10 more)

### Community 19 - "test_tenants_assets_intel.py"
Cohesion: 0.20
Nodes (11): IntelMatcher, TTLCache, _enroll_device(), _login(), _make_csr(), _mk_user(), _setup_clients(), test_f44_strict_tenant_isolation_and_mssp_metering() (+3 more)

### Community 20 - "dashboard_api.py"
Cohesion: 0.08
Nodes (41): AlertUpdateRequest, AssetCreateRequest, AssetUpdateRequest, BaselineEvaluateRequest, BaselineExpectedRequest, CaseCreateRequest, CaseNoteRequest, CaseReportRequest (+33 more)

### Community 21 - "compilerOptions"
Cohesion: 0.11
Nodes (17): compilerOptions, allowImportingTsExtensions, isolatedModules, jsx, lib, module, moduleResolution, noEmit (+9 more)

### Community 22 - "verify_client_cert"
Cohesion: 0.21
Nodes (4): _parse_client_cert(), _signing_hash(), VerifiedClientCert, verify_client_cert()

### Community 23 - "redact_connector"
Cohesion: 0.50
Nodes (3): configure_intel_connector(), list_intel_connectors(), redact_connector()

### Community 24 - "Alert"
Cohesion: 0.05
Nodes (45): evaluate_silent_devices(), Alert, _call_local_llm(), explain_alert(), explain_incident(), _parse_llm_json(), _redact_event_preview(), redact_payload() (+37 more)

### Community 25 - "compute_event_id"
Cohesion: 0.18
Nodes (8): compute_event_id(), _base_event(), test_clock_skew_flagging_and_utc_normalization(), test_compute_event_id_deterministic_and_utc_canonical(), test_invalid_enum_ip_and_schema_version_rejected(), test_truncation_and_flag_on_raw_and_message(), test_truncation_on_process_command_line_and_multibyte_utf8(), test_valid_linux_and_windows_events()

### Community 26 - "_format_utc_iso"
Cohesion: 0.08
Nodes (4): _format_utc_iso(), _sanitize_details(), _sanitize_value(), _utc_now()

### Community 27 - "DashboardAPIError"
Cohesion: 0.06
Nodes (33): DashboardAPIError, add_playbook_allowlist_endpoint(), add_rule_exclusion(), certin_report_endpoint(), create_case_endpoint(), create_dpdp_breach_endpoint(), create_dpdp_consent_endpoint(), create_notification_channel_endpoint() (+25 more)

### Community 29 - "test_auth.py"
Cohesion: 0.17
Nodes (12): ensure_user(), hash_password(), verify_password(), _login_with_mfa(), _setup_app(), test_account_lockout_after_5_failed_logins_and_mfa_expiry(), test_cookie_flags_hashed_storage_and_logout(), test_password_hashing_and_ensure_user() (+4 more)

### Community 30 - "InternalCA"
Cohesion: 0.16
Nodes (6): InternalCA, IssuedCertificate, _make_csr(), test_s03_csr_subject_and_san_ignored_and_cert_identity_enforced(), test_storage_seeding_ca_persistence_and_invalid_csr(), test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history()

### Community 31 - "LogExplorerPage"
Cohesion: 0.08
Nodes (20): exportAlertsCsv(), CasesPage(), handleAddNote(), handleApplyExclusion(), handleCreateCase(), handleGenerateReport(), handleUpdateCase(), openCase() (+12 more)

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

### Community 47 - "replay_historical_rule"
Cohesion: 0.40
Nodes (4): get_stats(), replay_historical_rule(), search_events(), _parse_utc_param()

### Community 48 - "_normalize_utc"
Cohesion: 0.15
Nodes (16): _check_lockout(), _apply_exclusion_to_rule(), _build_fp_exclusion_suggestion(), calculate_sla_due(), CaseError, CaseValidationError, check_sla_breaches(), _collect_linked_alert_ids() (+8 more)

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
Nodes (6): _login(), _mk_user(), _seed_events(), test_dsl_validation_injection_rejection_and_llm(), test_nl_search_24_phrases_accuracy(), test_tenant_isolation_saved_searches_and_layouts()

### Community 59 - "sigma.py"
Cohesion: 0.12
Nodes (27): import_sigma_rules(), RuleStatus, build_mitre_coverage(), bulk_enable_sigma_rules(), _compile_field_expr(), _compile_field_value(), _compile_selection_block(), _compile_sigma_condition() (+19 more)

### Community 60 - "IncidentsPage.tsx"
Cohesion: 0.12
Nodes (26): api, AlertDrawer(), handleSaveCommentOrAssign(), loadDetail(), submitUpdate(), EntityDrawer(), eventsToTimeline(), ClickableEntityType (+18 more)

### Community 62 - "SkeletonRows"
Cohesion: 0.04
Nodes (43): EntityLink(), DeviceStatusBadge(), EmptyState(), ErrorState(), SkeletonRows(), Timestamp(), AuditPage(), CertinTab() (+35 more)

### Community 63 - "test_compliance_and_health.py"
Cohesion: 0.32
Nodes (11): create_user(), UserRole, _enroll_device(), _login(), _make_csr(), _mk_user(), _setup_apps(), test_f41_dpdp_personal_data_severity_boost_breach_workflow_consents_and_export() (+3 more)

### Community 64 - "ca.py"
Cohesion: 0.20
Nodes (3): CertificateError, CertificateVerificationError, InvalidCSRError

### Community 65 - "OverviewPage.tsx"
Cohesion: 0.13
Nodes (22): normalizeEntityType(), EventsChart(), DEFAULT_PERSONA_WIDGETS, defaultWidgetConfig(), mergeSavedWidgets(), OverviewPage(), handleRunPinned(), renderWidget() (+14 more)

### Community 66 - "ca.py"
Cohesion: 0.24
Nodes (10): DeviceOS, _sample_event(), _login(), _make_event(), _setup_env(), test_t09_alert_grouping_workflow_optimistic_locking_and_detail(), test_t10_stats_match_stored_events_and_alerts(), test_t11_and_s02_event_search_filters_cursor_pagination_and_plain_text_q() (+2 more)

### Community 67 - "nl_search.py"
Cohesion: 0.10
Nodes (13): GeoResolver, _add_filter(), _coerce_bool(), execute_dsl_search(), _extract_time_range(), _format_dsl_val(), _match_geo_filter(), NLTranslationError (+5 more)

### Community 68 - "create_dashboard_app"
Cohesion: 0.16
Nodes (11): error_payload(), request_id(), create_dashboard_app(), _handle_api_error(), _handle_validation_error(), _login(), _mk_user(), test_cases_sla_breach_notification_fp_exclusion_and_reports() (+3 more)

### Community 69 - "crypto_enroll.go"
Cohesion: 0.14
Nodes (3): enrollRequest, enrollResponse, renewRequest

### Community 70 - "parse_iocs_csv"
Cohesion: 0.22
Nodes (5): import_assets(), import_intel(), parse_assets_csv(), parse_iocs_csv(), parse_stix_bundle()

### Community 71 - "Any"
Cohesion: 0.12
Nodes (7): get_threat_map(), AbuseIPDBConnector, AlienVaultOTXConnector, build_threat_map(), IntelConnector, MISPConnector, VirusTotalConnector

### Community 72 - "NormalizedEvent"
Cohesion: 0.06
Nodes (24): adjust_severity_for_asset(), AlertHistoryEntry, builtin_rules(), _compute_group_key(), DetectionEngine, DetectionResult, DeviceContext, escalate_crown_jewel() (+16 more)

### Community 73 - "StorageUnavailableError"
Cohesion: 0.33
Nodes (3): StorageUnavailableError, test_storage_unavailable_returns_503_and_allows_clean_retry(), _fail_persist()

### Community 74 - "WindowsEventRecord"
Cohesion: 0.31
Nodes (4): ChannelPoller, fakePoller, WindowsEventRecord, winEventLogPoller

### Community 75 - "test_e2e_v1.py"
Cohesion: 0.29
Nodes (10): _b64_cert(), _dash_login(), _gzip_json(), _make_rsa_csr(), _mint_and_enroll(), _setup_dual_stack(), test_e2e_attack_scenarios_a01_through_a07(), send() (+2 more)

### Community 76 - "Hybrid SIEM Dashboard (v1 MVP)"
Cohesion: 0.33
Nodes (5): Agent Setup, Docker Compose Stack, Hybrid SIEM Dashboard (v1 MVP + v2 SOC & India Compliance), Local Setup & Run, Test & Verification Commands

### Community 77 - "UserRole"
Cohesion: 0.36
Nodes (6): _ev(), _login(), _mk_user(), test_baselines_14_day_learning_anomalies_and_expected_suppression(), test_historical_rule_replay_and_exclusion_tuning(), test_sigma_import_single_multidoc_zip_bulk_enable_and_mitre_coverage()

### Community 78 - "render_dsl_text"
Cohesion: 0.33
Nodes (5): create_saved_search_endpoint(), dsl_search_endpoint(), list_saved_searches_endpoint(), nl_search_endpoint(), render_dsl_text()

### Community 79 - "_error_payload"
Cohesion: 0.50
Nodes (4): _handle_api_error(), _handle_validation_error(), _error_payload(), _request_id()

### Community 80 - "Config"
Cohesion: 0.30
Nodes (12): defaultConfig(), loadConfig(), resolveAgentPath(), buildHTTPClient(), certPaths(), enrollDevice(), ensureEnrolled(), generateECKeyAndCSR() (+4 more)

### Community 83 - "event_xml.go"
Cohesion: 0.21
Nodes (7): buildSummaryMessage(), parseWindowsEventXML(), rawUserDataNode, rawXMLEvent, WindowsProviderMeta, WindowsSystemMeta, WindowsTimeMeta

### Community 84 - "_patch_dpdp_consent"
Cohesion: 0.67
Nodes (3): _patch_dpdp_consent(), update_dpdp_consent_body_endpoint(), update_dpdp_consent_endpoint()

### Community 88 - "winevt_windows.go"
Cohesion: 0.43
Nodes (5): TestLiveWindowsEventLogProbe(), evtClose(), evtRenderXML(), latestChannelRecordID(), pollWindowsChannel()

### Community 89 - "newForwarder"
Cohesion: 0.32
Nodes (7): newForwarder(), stateFilePath(), TestForwarderEnrollIngestHeartbeatAndBookmarks(), TestParseWindowsEventXMLFormats(), main(), resolveDefaultConfigPath(), loadState()

### Community 97 - "storage.py"
Cohesion: 0.10
Nodes (10): _decode_search_cursor(), _encode_search_cursor(), EnrollRequest, RenewRequest, LoginRequest, MFARequest, _get_fernet(), compute_audit_entry_hash() (+2 more)

## Knowledge Gaps
- **2 isolated node(s):** `hybrid-siem`, `siem-forwarder`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 750 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **12 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Storage` connect `Storage` to `test_opensearch_adapter_and_pipeline_worker`, `playbooks.py`, `Conventions`, `create_agent_router`, `create_agent_app`, `typing`, `create_dashboard_router`, `notifier.py`, `baselines.py`, `test_tenants_assets_intel.py`, `dashboard_api.py`, `verify_client_cert`, `Alert`, `_format_utc_iso`, `test_auth.py`, `InternalCA`, `_normalize_utc`, `_normalize_utc`, `test_nl_search_and_layouts.py`, `sigma.py`, `.persist_ingest_batch`, `test_compliance_and_health.py`, `ca.py`, `ca.py`, `nl_search.py`, `create_dashboard_app`, `Any`, `NormalizedEvent`, `StorageUnavailableError`, `test_e2e_v1.py`, `UserRole`, `.get_tenant`, `storage.py`?**
  _High betweenness centrality (0.127) - this node is a cross-community bridge._
- **Are the 74 inferred relationships involving `Storage` (e.g. with `Conventions` and `PipelineWorker`) actually correct?**
  _`Storage` has 74 INFERRED edges - model-reasoned connections that need verification._
- **What connects `hybrid-siem`, `siem-forwarder` to the rest of the system?**
  _2 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `App.tsx` be split into smaller, more focused modules?**
  _Cohesion score 0.06848357791754019 - nodes in this community are weakly interconnected._
- **Why does `create_dashboard_router()` connect `create_dashboard_router` to `playbooks.py`, `Conventions`, `DetectionEngine`, `Storage`, `notifier.py`, `baselines.py`, `dashboard_api.py`, `redact_connector`, `Alert`, `DashboardAPIError`, `_normalize_utc`, `replay_historical_rule`, `_normalize_utc`, `sigma.py`, `ca.py`, `nl_search.py`, `create_dashboard_app`, `parse_iocs_csv`, `Any`, `NormalizedEvent`, `render_dsl_text`, `_patch_dpdp_consent`?**
  _High betweenness centrality (0.046) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `create_dashboard_router()` (e.g. with `_bind_runtime()` and `IncidentOperationError`) actually correct?**
  _`create_dashboard_router()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Should `test_opensearch_adapter_and_pipeline_worker` be split into smaller, more focused modules?**
  _Cohesion score 0.07342995169082125 - nodes in this community are weakly interconnected._