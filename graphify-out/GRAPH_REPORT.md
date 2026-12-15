# Graph Report - siem dashboard  (2026-12-15)

## Corpus Check
- 112 files · ~153,806 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 6 file(s) not represented in the graph (top: (none) 2, .rules 1, .db-shm 1)

## Summary
- 2129 nodes · 6723 edges · 87 communities (76 shown, 11 thin omitted)
- Extraction: 90% EXTRACTED · 10% INFERRED · 0% AMBIGUOUS · INFERRED: 694 edges (avg confidence: 0.9)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `1ff78d17`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- App.tsx
- test_opensearch_adapter_and_pipeline_worker
- playbooks.py
- frontend
- auth.py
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
- verify_client_cert
- redact_connector
- Alert
- compute_event_id
- _format_utc_iso
- hashlib
- SigmaImporterPanel
- ._row_to_alert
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
- OverviewPage.tsx
- ca.py
- nl_search.py
- Alert
- crypto_enroll.go
- Severity
- Any
- NormalizedEvent
- WindowsEventRecord
- test_e2e_v1.py
- Hybrid SIEM Dashboard (v1 MVP)
- UserRole
- _normalize_utc
- Config
- event_xml.go
- ForwarderState
- winevt_windows.go
- newForwarder
- Any
- PipelineWorker
- siem-forwarder
- storage.py
- _serve_case_report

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
- `Repository Layout` --references--> `InMemoryTopicBus`  [INFERRED]
  README.md → siem/adapters.py
- `Repository Layout` --references--> `OpenSearchAdapter`  [INFERRED]
  README.md → siem/adapters.py
- `Conventions` --references--> `InternalCA`  [INFERRED]
  AGENTS.md → siem/ca.py
- `Conventions` --references--> `Storage`  [INFERRED]
  AGENTS.md → siem/storage.py
- `Conventions` --references--> `DetectionEngine`  [INFERRED]
  AGENTS.md → siem/detection.py

## Import Cycles
- None detected.

## Communities (87 total, 11 thin omitted)

### Community 0 - "App.tsx"
Cohesion: 0.07
Nodes (35): setActiveTenantId(), setCsrfToken(), setUnauthorizedHandler(), App(), handleLogout(), handleTenantChange(), onKeyDown(), EMPTY_LOG_FILTERS (+27 more)

### Community 1 - "test_opensearch_adapter_and_pipeline_worker"
Cohesion: 0.14
Nodes (5): OpenSearchAdapter, OpenSearchConfig, StorageUnavailableError, test_opensearch_adapter_and_pipeline_worker(), _fail_persist()

### Community 2 - "playbooks.py"
Cohesion: 0.12
Nodes (18): approve_playbook_run(), check_safety_allowlist(), create_or_update_playbook(), _execute_steps(), _infer_target_type(), _is_rfc5737_doc_ip(), _normalize_user_token(), playbook_matches_trigger() (+10 more)

### Community 3 - "frontend"
Cohesion: 0.04
Nodes (44): build, depends_on, environment, networks, ports, volumes, POSTGRES_DB, POSTGRES_PASSWORD_FILE (+36 more)

### Community 4 - "auth.py"
Cohesion: 0.07
Nodes (32): _check_lockout(), _cookie_secure(), create_auth_router(), login(), logout(), _rate_limit(), verify_mfa(), ensure_user() (+24 more)

### Community 5 - "outputs"
Cohesion: 0.06
Nodes (32): db, dummy, interval_sec, name, path, rate, read_from_tail, storage.type (+24 more)

### Community 6 - "outputs"
Cohesion: 0.06
Nodes (32): channels, db, dummy, event_data_as_map, interval_sec, name, rate, storage.type (+24 more)

### Community 7 - "DetectionEngine"
Cohesion: 0.21
Nodes (22): DetectionEngine, _max_severity(), Action, Category, Severity, _sample_event(), _make_event(), test_t09_alert_grouping_workflow_optimistic_locking_and_detail() (+14 more)

### Community 8 - "create_agent_router"
Cohesion: 0.10
Nodes (17): AgentAPIError, _handle_api_error(), _handle_validation_error(), create_agent_router(), _enforce_rate_limit(), enroll_device(), heartbeat(), ingest_events() (+9 more)

### Community 9 - "normaliser.py"
Cohesion: 0.27
Nodes (14): _detect_host_mismatch(), _extract_event_time(), _lookup_userdata(), NormalisationError, _normalise_auditd(), _normalise_journald(), _normalise_windows(), _parse_timestamp() (+6 more)

### Community 10 - "DeviceOS"
Cohesion: 0.13
Nodes (19): create_agent_app(), InternalCA, IssuedCertificate, DeviceOS, _make_csr(), test_s03_csr_subject_and_san_ignored_and_cert_identity_enforced(), test_storage_seeding_ca_persistence_and_invalid_csr(), test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history() (+11 more)

### Community 11 - "Storage"
Cohesion: 0.07
Nodes (3): _escape_like(), Storage, test_playbook_allowlist_dry_run_approval_and_rollback()

### Community 12 - "package.json"
Cohesion: 0.10
Nodes (23): dependencies, react@^19.0.0, react-dom@^19.0.0, devDependencies, @types/react@^19.0.0, @types/react-dom@^19.0.0, typescript@^5.7.2, vite@^6.0.3 (+15 more)

### Community 13 - "typing"
Cohesion: 0.13
Nodes (6): create_agent_server_app(), create_app(), _LazyASGIApp, main(), _serve_dual(), test_server_serves_static_frontend_without_shadowing_v1()

### Community 14 - "types.ts"
Cohesion: 0.04
Nodes (93): ApiError, appendTenantParam(), request(), requestBlob(), CASE_STATUS_LABELS, CASE_STATUSES, ALLOWED_DSL_FIELDS, ALLOWED_DSL_OPS (+85 more)

### Community 15 - "create_dashboard_router"
Cohesion: 0.05
Nodes (85): DashboardAPIError, resolve_tenant_scope(), create_dashboard_router(), add_case_note_endpoint(), add_playbook_allowlist_endpoint(), add_rule_exclusion(), approve_playbook_run_endpoint(), bulk_enable_sigma() (+77 more)

### Community 16 - "notifier.py"
Cohesion: 0.11
Nodes (19): _notify_breach(), decrypt_api_key(), _build_channel_payload(), _callback_hmac_key(), decrypt_channel_secrets(), _deliver_via_transport(), dispatch_notification(), handle_telegram_ack_callback() (+11 more)

### Community 17 - "baselines.py"
Cohesion: 0.17
Nodes (11): _build_anomaly_alert(), _compute_volume_stats(), _enrich_baseline(), evaluate_baselines(), _extract_proc_name(), list_enriched_baselines(), mark_baseline_expected(), _parse_hour_value() (+3 more)

### Community 18 - "_compile_condition"
Cohesion: 0.26
Nodes (18): _compile_condition(), consume(), parse_and(), parse_not(), parse_or(), parse_predicate(), _cmp(), _contains() (+10 more)

### Community 19 - "test_tenants_assets_intel.py"
Cohesion: 0.17
Nodes (13): Conventions, IntelMatcher, TTLCache, _enroll_device(), _login(), _make_csr(), _mk_user(), _setup_clients() (+5 more)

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
Cohesion: 0.06
Nodes (41): _call_local_llm(), explain_alert(), explain_incident(), _parse_llm_json(), _redact_event_preview(), redact_payload(), redact_text(), _static_alert_explanation() (+33 more)

### Community 25 - "compute_event_id"
Cohesion: 0.15
Nodes (9): compute_event_id(), _truncate_utf8(), _base_event(), test_clock_skew_flagging_and_utc_normalization(), test_compute_event_id_deterministic_and_utc_canonical(), test_invalid_enum_ip_and_schema_version_rejected(), test_truncation_and_flag_on_raw_and_message(), test_truncation_on_process_command_line_and_multibyte_utf8() (+1 more)

### Community 26 - "_format_utc_iso"
Cohesion: 0.09
Nodes (4): _format_utc_iso(), _sanitize_details(), _sanitize_value(), _utc_now()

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
Cohesion: 0.21
Nodes (7): _ev(), _login(), _mk_user(), _seed_events(), test_dsl_validation_injection_rejection_and_llm(), test_nl_search_24_phrases_accuracy(), test_tenant_isolation_saved_searches_and_layouts()

### Community 59 - "sigma.py"
Cohesion: 0.11
Nodes (27): import_sigma_rules(), RuleStatus, build_mitre_coverage(), bulk_enable_sigma_rules(), _compile_field_expr(), _compile_field_value(), _compile_selection_block(), _compile_sigma_condition() (+19 more)

### Community 60 - "IncidentsPage.tsx"
Cohesion: 0.12
Nodes (26): api, AlertDrawer(), handleSaveCommentOrAssign(), loadDetail(), submitUpdate(), EntityDrawer(), eventsToTimeline(), ClickableEntityType (+18 more)

### Community 62 - "SkeletonRows"
Cohesion: 0.04
Nodes (43): EntityLink(), DeviceStatusBadge(), EmptyState(), ErrorState(), SkeletonRows(), Timestamp(), AuditPage(), CertinTab() (+35 more)

### Community 63 - "test_compliance_and_health.py"
Cohesion: 0.41
Nodes (9): _enroll_device(), _login(), _make_csr(), _mk_user(), _setup_apps(), test_f41_dpdp_personal_data_severity_boost_breach_workflow_consents_and_export(), test_f42_certin_countdown_report_checklist_ntp_and_audit_hash_chain_tamper(), test_f42_certin_retention_compliant_and_non_compliant_enforcement() (+1 more)

### Community 65 - "OverviewPage.tsx"
Cohesion: 0.13
Nodes (22): normalizeEntityType(), EventsChart(), DEFAULT_PERSONA_WIDGETS, defaultWidgetConfig(), mergeSavedWidgets(), OverviewPage(), handleRunPinned(), renderWidget() (+14 more)

### Community 66 - "ca.py"
Cohesion: 0.13
Nodes (8): CertificateError, CertificateVerificationError, InvalidCSRError, _login(), _setup_env(), test_t11_and_s02_event_search_filters_cursor_pagination_and_plain_text_q(), test_t12_device_tokens_device_health_and_silent_device_alert(), test_t16_custom_rules_crud_replay_and_audit()

### Community 67 - "nl_search.py"
Cohesion: 0.08
Nodes (18): create_saved_search_endpoint(), dsl_search_endpoint(), list_saved_searches_endpoint(), nl_search_endpoint(), GeoResolver, _add_filter(), _coerce_bool(), execute_dsl_search() (+10 more)

### Community 68 - "Alert"
Cohesion: 0.13
Nodes (9): evaluate_silent_devices(), Alert, _compute_incident_severity(), _login(), _mk_user(), _seed_alert_and_incident(), test_cases_sla_breach_notification_fp_exclusion_and_reports(), _transport() (+1 more)

### Community 69 - "crypto_enroll.go"
Cohesion: 0.14
Nodes (3): enrollRequest, enrollResponse, renewRequest

### Community 70 - "Severity"
Cohesion: 0.19
Nodes (11): normalize_batch(), normalize_record(), test_auditd_normalisation(), test_device_identity_never_trusted_from_payload_and_flags_mismatch(), test_journald_prevents_program_spoofing_from_message_text(), test_journald_sshd_and_sshd_session_variants(), test_journald_useradd_usermod_gpasswd_and_priority_mapping(), test_s05_embedded_newlines_cannot_forge_extra_events() (+3 more)

### Community 71 - "Any"
Cohesion: 0.08
Nodes (12): get_threat_map(), import_assets(), import_intel(), AbuseIPDBConnector, AlienVaultOTXConnector, build_threat_map(), IntelConnector, MISPConnector (+4 more)

### Community 72 - "NormalizedEvent"
Cohesion: 0.07
Nodes (20): Repository Layout, AlertHistoryEntry, builtin_rules(), _compute_group_key(), DetectionResult, DeviceContext, evaluate_heartbeat_silence(), _event_matches_exclusions() (+12 more)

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
Cohesion: 0.24
Nodes (9): create_user(), UserRole, test_cookie_secure_env_override_for_local_http(), _ev(), _login(), _mk_user(), test_baselines_14_day_learning_anomalies_and_expected_suppression(), test_historical_rule_replay_and_exclusion_tuning() (+1 more)

### Community 78 - "_normalize_utc"
Cohesion: 0.12
Nodes (4): AlertConflictError, AlertStatus, AlertValidationError, _normalize_utc()

### Community 80 - "Config"
Cohesion: 0.30
Nodes (12): defaultConfig(), loadConfig(), resolveAgentPath(), buildHTTPClient(), certPaths(), enrollDevice(), ensureEnrolled(), generateECKeyAndCSR() (+4 more)

### Community 83 - "event_xml.go"
Cohesion: 0.21
Nodes (7): buildSummaryMessage(), parseWindowsEventXML(), rawUserDataNode, rawXMLEvent, WindowsProviderMeta, WindowsSystemMeta, WindowsTimeMeta

### Community 88 - "winevt_windows.go"
Cohesion: 0.43
Nodes (5): TestLiveWindowsEventLogProbe(), evtClose(), evtRenderXML(), latestChannelRecordID(), pollWindowsChannel()

### Community 89 - "newForwarder"
Cohesion: 0.32
Nodes (7): newForwarder(), stateFilePath(), TestForwarderEnrollIngestHeartbeatAndBookmarks(), TestParseWindowsEventXMLFormats(), main(), resolveDefaultConfigPath(), loadState()

### Community 90 - "Any"
Cohesion: 0.16
Nodes (5): _decode_search_cursor(), _encode_search_cursor(), InMemoryTopicBus, TopicConsumer, TopicProducer

### Community 91 - "PipelineWorker"
Cohesion: 0.20
Nodes (4): KafkaConfig, KafkaEnvelope, PipelineResult, PipelineWorker

### Community 97 - "storage.py"
Cohesion: 0.12
Nodes (6): EnrollRequest, RenewRequest, DeadLetterRecord, compute_audit_entry_hash(), _decode_event_cursor(), _encode_event_cursor()

### Community 98 - "_serve_case_report"
Cohesion: 0.67
Nodes (3): get_case_report_endpoint(), post_case_report_endpoint(), _serve_case_report()

## Knowledge Gaps
- **2 isolated node(s):** `hybrid-siem`, `siem-forwarder`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 750 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **11 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Storage` connect `Storage` to `test_opensearch_adapter_and_pipeline_worker`, `playbooks.py`, `auth.py`, `create_agent_router`, `DeviceOS`, `typing`, `create_dashboard_router`, `notifier.py`, `baselines.py`, `test_tenants_assets_intel.py`, `dashboard_api.py`, `verify_client_cert`, `Alert`, `_format_utc_iso`, `._row_to_alert`, `_normalize_utc`, `_normalize_utc`, `test_nl_search_and_layouts.py`, `sigma.py`, `.persist_ingest_batch`, `test_compliance_and_health.py`, `ca.py`, `nl_search.py`, `Alert`, `Any`, `NormalizedEvent`, `test_e2e_v1.py`, `UserRole`, `PipelineWorker`, `storage.py`?**
  _High betweenness centrality (0.127) - this node is a cross-community bridge._
- **Are the 75 inferred relationships involving `Storage` (e.g. with `Conventions` and `PipelineWorker`) actually correct?**
  _`Storage` has 75 INFERRED edges - model-reasoned connections that need verification._
- **What connects `hybrid-siem`, `siem-forwarder` to the rest of the system?**
  _2 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `App.tsx` be split into smaller, more focused modules?**
  _Cohesion score 0.06848357791754019 - nodes in this community are weakly interconnected._
- **Why does `create_dashboard_router()` connect `create_dashboard_router` to `playbooks.py`, `auth.py`, `create_agent_router`, `DeviceOS`, `Storage`, `notifier.py`, `baselines.py`, `dashboard_api.py`, `redact_connector`, `Alert`, `hashlib`, `._row_to_alert`, `_normalize_utc`, `replay_historical_rule`, `_normalize_utc`, `sigma.py`, `nl_search.py`, `Any`, `NormalizedEvent`, `_serve_case_report`?**
  _High betweenness centrality (0.050) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `create_dashboard_router()` (e.g. with `_bind_runtime()` and `IncidentOperationError`) actually correct?**
  _`create_dashboard_router()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Should `test_opensearch_adapter_and_pipeline_worker` be split into smaller, more focused modules?**
  _Cohesion score 0.13666666666666666 - nodes in this community are weakly interconnected._