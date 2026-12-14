# Graph Report - siem dashboard  (2026-12-14)

## Corpus Check
- 86 files · ~105,475 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 4 file(s) not represented in the graph (top: (none) 2, .rules 1, .lock 1)

## Summary
- 1676 nodes · 5194 edges · 82 communities (69 shown, 13 thin omitted)
- Extraction: 89% EXTRACTED · 11% INFERRED · 0% AMBIGUOUS · INFERRED: 588 edges (avg confidence: 0.91)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `8bf54799`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- App.tsx
- test_opensearch_adapter_and_pipeline_worker
- DetectionEngine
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
- server.py
- test_auth.py
- create_dashboard_router
- notifier.py
- nl_search.py
- _compile_condition
- test_tenants_assets_intel.py
- dashboard_api.py
- compilerOptions
- ._hydrate_incident_locked
- IntelMatcher
- Alert
- Action
- _format_utc_iso
- _make_event
- test_dashboard_api.py
- create_dashboard_app
- storage.py
- Hybrid SIEM Dashboard (v1 MVP)
- 4. Playbooks
- 4. Screens
- enroll.sh
- hybrid-siem
- 3. Rules
- Conventions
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
- storage.py
- .persist_ingest_batch
- test_incidents_entities_explain.py
- verify_client_cert
- baselines.py
- .query_entity_records
- .sign_csr
- playbooks.py
- ._apply_safety_limits_and_flags
- explainer.py
- DeviceContext
- NormalizedEvent
- _refresh_incident_record
- execute_dsl_search
- test_cases_sla_breach_notification_fp_exclusion_and_reports
- ._row_to_device
- parse_iocs_csv
- create_dashboard_app
- .append_audit_log
- check_safety_allowlist
- replay_historical_rule

## God Nodes (most connected - your core abstractions)
1. `Storage` - 276 edges
2. `create_dashboard_router()` - 145 edges
3. `resolve_tenant_scope()` - 80 edges
4. `NormalizedEvent` - 78 edges
5. `_format_utc_iso()` - 78 edges
6. `DeviceOS` - 74 edges
7. `Severity` - 69 edges
8. `_normalize_utc()` - 67 edges
9. `DashboardAPIError` - 64 edges
10. `Alert` - 59 edges

## Surprising Connections (you probably didn't know these)
- `Conventions` --references--> `check_sla_breaches()`  [INFERRED]
  AGENTS.md → siem/cases.py
- `Conventions` --references--> `Storage`  [INFERRED]
  AGENTS.md → siem/storage.py
- `Conventions` --references--> `create_agent_app()`  [INFERRED]
  AGENTS.md → siem/agent_api.py
- `Conventions` --references--> `create_agent_router()`  [INFERRED]
  AGENTS.md → siem/agent_api.py
- `Conventions` --references--> `require_roles()`  [INFERRED]
  AGENTS.md → siem/auth.py

## Import Cycles
- None detected.

## Communities (82 total, 13 thin omitted)

### Community 0 - "App.tsx"
Cohesion: 0.07
Nodes (67): api, ApiError, request(), setCsrfToken(), setUnauthorizedHandler(), App(), EMPTY_LOG_FILTERS, AlertDrawer() (+59 more)

### Community 1 - "test_opensearch_adapter_and_pipeline_worker"
Cohesion: 0.08
Nodes (11): Repository Layout, InMemoryTopicBus, KafkaConfig, OpenSearchAdapter, OpenSearchConfig, TopicConsumer, TopicProducer, Severity (+3 more)

### Community 2 - "DetectionEngine"
Cohesion: 0.08
Nodes (8): builtin_rules(), _compute_group_key(), DetectionEngine, DetectionResult, replay_rule(), Rule, SuppressionRule, test_builtin_rules_have_expected_attack_v19_mappings()

### Community 3 - "frontend"
Cohesion: 0.04
Nodes (44): build, depends_on, environment, networks, ports, volumes, POSTGRES_DB, POSTGRES_PASSWORD_FILE (+36 more)

### Community 4 - "compute_event_id"
Cohesion: 0.24
Nodes (8): compute_event_id(), _base_event(), test_clock_skew_flagging_and_utc_normalization(), test_compute_event_id_deterministic_and_utc_canonical(), test_invalid_enum_ip_and_schema_version_rejected(), test_truncation_and_flag_on_raw_and_message(), test_truncation_on_process_command_line_and_multibyte_utf8(), test_valid_linux_and_windows_events()

### Community 5 - "outputs"
Cohesion: 0.06
Nodes (32): db, dummy, interval_sec, name, path, rate, read_from_tail, storage.type (+24 more)

### Community 6 - "outputs"
Cohesion: 0.06
Nodes (32): channels, db, dummy, event_data_as_map, interval_sec, name, rate, storage.type (+24 more)

### Community 7 - "Severity"
Cohesion: 0.35
Nodes (14): Action, Category, ProcessInfo, _make_event(), test_a01_r001_windows_audit_log_cleared(), test_a02_t08_r002_threshold_case_insensitive_and_window(), test_a03_r003_failed_logins_followed_by_success(), test_a04_r004_and_r005_account_and_privileged_group_sid_matching() (+6 more)

### Community 8 - "create_agent_router"
Cohesion: 0.10
Nodes (16): AgentAPIError, _handle_api_error(), _handle_validation_error(), create_agent_router(), _enforce_rate_limit(), enroll_device(), heartbeat(), ingest_events() (+8 more)

### Community 9 - "normaliser.py"
Cohesion: 0.30
Nodes (12): _detect_host_mismatch(), _extract_event_time(), _lookup_userdata(), NormalisationError, _normalise_auditd(), _normalise_journald(), _normalise_windows(), _parse_timestamp() (+4 more)

### Community 10 - "DeviceOS"
Cohesion: 0.19
Nodes (12): create_agent_app(), _enroll_device(), _make_csr(), test_heartbeat_updates_last_seen_and_agent_version(), test_ingest_and_heartbeat_require_valid_non_revoked_cert(), test_ingest_validation_errors(), test_rate_limiting_returns_429_with_retry_after(), test_s03_ingest_binds_device_from_cert_and_flags_host_mismatch() (+4 more)

### Community 12 - "package.json"
Cohesion: 0.10
Nodes (23): dependencies, react@^19.0.0, react-dom@^19.0.0, devDependencies, @types/react@^19.0.0, @types/react-dom@^19.0.0, typescript@^5.7.2, vite@^6.0.3 (+15 more)

### Community 13 - "server.py"
Cohesion: 0.13
Nodes (6): create_agent_server_app(), create_app(), _LazyASGIApp, main(), _serve_dual(), test_server_serves_static_frontend_without_shadowing_v1()

### Community 14 - "test_auth.py"
Cohesion: 0.15
Nodes (13): ensure_user(), hash_password(), require_roles(), verify_password(), _login_with_mfa(), _setup_app(), test_account_lockout_after_5_failed_logins_and_mfa_expiry(), test_cookie_flags_hashed_storage_and_logout() (+5 more)

### Community 15 - "create_dashboard_router"
Cohesion: 0.06
Nodes (63): DashboardAPIError, resolve_tenant_scope(), create_dashboard_router(), add_case_note_endpoint(), add_playbook_allowlist_endpoint(), add_rule_exclusion(), approve_playbook_run_endpoint(), bulk_enable_sigma() (+55 more)

### Community 16 - "notifier.py"
Cohesion: 0.11
Nodes (20): _notify_breach(), decrypt_api_key(), encrypt_api_key(), _build_channel_payload(), _callback_hmac_key(), decrypt_channel_secrets(), _deliver_via_transport(), dispatch_notification() (+12 more)

### Community 17 - "nl_search.py"
Cohesion: 0.12
Nodes (8): _add_filter(), _coerce_bool(), _extract_time_range(), NLTranslationError, QueryDSL, QueryFilter, translate_nl_search(), translate_nl_to_dsl()

### Community 18 - "_compile_condition"
Cohesion: 0.26
Nodes (18): _compile_condition(), consume(), parse_and(), parse_not(), parse_or(), parse_predicate(), _cmp(), _contains() (+10 more)

### Community 19 - "test_tenants_assets_intel.py"
Cohesion: 0.21
Nodes (10): TTLCache, _enroll_device(), _login(), _make_csr(), _mk_user(), _setup_clients(), test_f44_strict_tenant_isolation_and_mssp_metering(), test_f51_ioc_csv_stix_import_ttl_cache_and_ingest_alerting() (+2 more)

### Community 20 - "dashboard_api.py"
Cohesion: 0.10
Nodes (35): AlertUpdateRequest, AssetCreateRequest, AssetUpdateRequest, BaselineEvaluateRequest, BaselineExpectedRequest, CaseCreateRequest, CaseNoteRequest, CaseReportRequest (+27 more)

### Community 21 - "compilerOptions"
Cohesion: 0.11
Nodes (17): compilerOptions, allowImportingTsExtensions, isolatedModules, jsx, lib, module, moduleResolution, noEmit (+9 more)

### Community 23 - "IntelMatcher"
Cohesion: 0.10
Nodes (10): configure_intel_connector(), get_threat_map(), list_intel_connectors(), AbuseIPDBConnector, AlienVaultOTXConnector, build_threat_map(), IntelConnector, MISPConnector (+2 more)

### Community 24 - "Alert"
Cohesion: 0.13
Nodes (14): Alert, _max_severity(), alert_tactic(), build_incident_timeline(), _build_incident_title(), _compute_incident_severity(), _describe_alert_step(), _entity_key() (+6 more)

### Community 25 - "Action"
Cohesion: 0.18
Nodes (12): DeadLetterRecord, normalize_batch(), normalize_record(), test_auditd_normalisation(), test_device_identity_never_trusted_from_payload_and_flags_mismatch(), test_journald_prevents_program_spoofing_from_message_text(), test_journald_sshd_and_sshd_session_variants(), test_journald_useradd_usermod_gpasswd_and_priority_mapping() (+4 more)

### Community 27 - "_make_event"
Cohesion: 0.45
Nodes (8): _login(), _make_event(), _setup_env(), test_t09_alert_grouping_workflow_optimistic_locking_and_detail(), test_t10_stats_match_stored_events_and_alerts(), test_t11_and_s02_event_search_filters_cursor_pagination_and_plain_text_q(), test_t12_device_tokens_device_health_and_silent_device_alert(), test_t16_custom_rules_crud_replay_and_audit()

### Community 28 - "test_dashboard_api.py"
Cohesion: 0.12
Nodes (7): CertificateError, CertificateVerificationError, InvalidCSRError, IssuedCertificate, _make_csr(), _sample_event(), test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history()

### Community 29 - "create_dashboard_app"
Cohesion: 0.22
Nodes (9): create_user(), UserRole, test_cookie_secure_env_override_for_local_http(), _ev(), _login(), _mk_user(), test_baselines_14_day_learning_anomalies_and_expected_suppression(), test_historical_rule_replay_and_exclusion_tuning() (+1 more)

### Community 30 - "storage.py"
Cohesion: 0.11
Nodes (11): _decode_search_cursor(), _encode_search_cursor(), EnrollRequest, RenewRequest, LoginRequest, MFARequest, _get_fernet(), IntelMatcher (+3 more)

### Community 31 - "Hybrid SIEM Dashboard (v1 MVP)"
Cohesion: 0.33
Nodes (5): Agent Setup, Docker Compose Stack, Hybrid SIEM Dashboard (v1 MVP), Local Setup & Run, Test & Verification Commands

### Community 32 - "4. Playbooks"
Cohesion: 0.11
Nodes (17): 1. Roles and contacts (fill in), 2. Times, 3. Standard process, 4. Playbooks, 5. Suspected compromise of the SIEM, 6. Reporting, 7. Incident record template, 8. Closing an alert (+9 more)

### Community 34 - "4. Screens"
Cohesion: 0.12
Nodes (15): 1. Principles, 2. Design tokens (dark theme default), 3. Navigation, 4.1 Overview, 4.2 Severity sections, 4.3 Alerts, 4.4 Alert detail (side drawer), 4.5 Log Explorer (+7 more)

### Community 38 - "3. Rules"
Cohesion: 0.12
Nodes (15): 1. Rule standard, 2. Common behaviour, 3. Rules, 4. Suppression, 5. Next rules to consider, 6. Rule template, Detection Rules, R001 Windows audit log cleared (+7 more)

### Community 39 - "Conventions"
Cohesion: 0.13
Nodes (13): Conventions, _check_lockout(), _cookie_secure(), create_auth_router(), login(), logout(), _rate_limit(), verify_mfa() (+5 more)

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
Cohesion: 0.29
Nodes (11): DeviceOS, _b64_cert(), _dash_login(), _gzip_json(), _make_rsa_csr(), _mint_and_enroll(), _setup_dual_stack(), test_e2e_attack_scenarios_a01_through_a07() (+3 more)

### Community 48 - "_normalize_utc"
Cohesion: 0.10
Nodes (15): _apply_exclusion_to_rule(), _build_fp_exclusion_suggestion(), calculate_sla_due(), CaseError, CaseValidationError, check_sla_breaches(), _collect_linked_alert_ids(), create_case_record() (+7 more)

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

### Community 60 - "storage.py"
Cohesion: 0.29
Nodes (4): AlertConflictError, AlertStatus, AlertValidationError, test_t09_grouping_50_repeats_status_updates_history_and_quiet_timeout()

### Community 62 - "test_incidents_entities_explain.py"
Cohesion: 0.21
Nodes (14): group_alerts_into_incidents(), DeviceInfo, _enroll_device(), _ingest_gzip(), _login(), _make_csr(), _mk_user(), _setup() (+6 more)

### Community 63 - "verify_client_cert"
Cohesion: 0.39
Nodes (3): _parse_client_cert(), VerifiedClientCert, verify_client_cert()

### Community 64 - "baselines.py"
Cohesion: 0.17
Nodes (11): _build_anomaly_alert(), _compute_volume_stats(), _enrich_baseline(), evaluate_baselines(), _extract_proc_name(), list_enriched_baselines(), mark_baseline_expected(), _parse_hour_value() (+3 more)

### Community 66 - ".sign_csr"
Cohesion: 0.19
Nodes (3): InternalCA, _signing_hash(), test_s03_csr_subject_and_san_ignored_and_cert_identity_enforced()

### Community 67 - "playbooks.py"
Cohesion: 0.15
Nodes (15): approve_playbook_run(), create_or_update_playbook(), _execute_steps(), _infer_target_type(), playbook_matches_trigger(), PlaybookAdapterRegistry, PlaybookConflictError, PlaybookError (+7 more)

### Community 69 - "explainer.py"
Cohesion: 0.19
Nodes (10): _call_local_llm(), explain_alert(), explain_incident(), _parse_llm_json(), _redact_event_preview(), redact_payload(), redact_text(), _static_alert_explanation() (+2 more)

### Community 70 - "DeviceContext"
Cohesion: 0.13
Nodes (10): KafkaEnvelope, PipelineResult, PipelineWorker, evaluate_baselines_endpoint(), evaluate_silent_devices(), AlertHistoryEntry, DeviceContext, DeviceType (+2 more)

### Community 71 - "NormalizedEvent"
Cohesion: 0.15
Nodes (9): _event_matches_exclusions(), _match_r001(), _match_r004(), _match_r005(), _match_r006(), _match_r007(), _extract_event_indicators(), NormalizedEvent (+1 more)

### Community 72 - "_refresh_incident_record"
Cohesion: 0.15
Nodes (11): entity_timeline_endpoint(), investigate_entity_endpoint(), merge_incidents_endpoint(), split_incident_endpoint(), _build_entity_timeline(), get_entity_timeline(), IncidentOperationError, investigate_entity() (+3 more)

### Community 73 - "execute_dsl_search"
Cohesion: 0.16
Nodes (9): create_saved_search_endpoint(), dsl_search_endpoint(), list_saved_searches_endpoint(), nl_search_endpoint(), GeoResolver, execute_dsl_search(), _format_dsl_val(), _match_geo_filter() (+1 more)

### Community 74 - "test_cases_sla_breach_notification_fp_exclusion_and_reports"
Cohesion: 0.18
Nodes (6): _login(), _mk_user(), test_cases_sla_breach_notification_fp_exclusion_and_reports(), _transport(), test_notifications_throttling_telegram_ack_rbac_and_tenant_isolation(), test_playbook_allowlist_dry_run_approval_and_rollback()

### Community 77 - "parse_iocs_csv"
Cohesion: 0.22
Nodes (5): import_assets(), import_intel(), parse_assets_csv(), parse_iocs_csv(), parse_stix_bundle()

### Community 78 - "create_dashboard_app"
Cohesion: 0.33
Nodes (5): error_payload(), request_id(), create_dashboard_app(), _handle_api_error(), _handle_validation_error()

### Community 80 - "check_safety_allowlist"
Cohesion: 0.33
Nodes (3): check_safety_allowlist(), _is_rfc5737_doc_ip(), _normalize_user_token()

### Community 81 - "replay_historical_rule"
Cohesion: 0.40
Nodes (4): get_stats(), replay_historical_rule(), search_events(), _parse_utc_param()

## Knowledge Gaps
- **1 isolated node(s):** `hybrid-siem`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 612 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **13 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Storage` connect `Storage` to `test_opensearch_adapter_and_pipeline_worker`, `create_agent_router`, `DeviceOS`, `server.py`, `test_auth.py`, `create_dashboard_router`, `notifier.py`, `nl_search.py`, `test_tenants_assets_intel.py`, `dashboard_api.py`, `._hydrate_incident_locked`, `IntelMatcher`, `Alert`, `_format_utc_iso`, `_make_event`, `test_dashboard_api.py`, `create_dashboard_app`, `storage.py`, `Conventions`, `_setup_dual_stack`, `_normalize_utc`, `test_nl_search_and_layouts.py`, `sigma.py`, `.persist_ingest_batch`, `test_incidents_entities_explain.py`, `verify_client_cert`, `baselines.py`, `.query_entity_records`, `.sign_csr`, `playbooks.py`, `explainer.py`, `DeviceContext`, `NormalizedEvent`, `_refresh_incident_record`, `execute_dsl_search`, `test_cases_sla_breach_notification_fp_exclusion_and_reports`, `._row_to_device`, `._row_to_alert`, `create_dashboard_app`, `.append_audit_log`, `check_safety_allowlist`?**
  _High betweenness centrality (0.178) - this node is a cross-community bridge._
- **Are the 63 inferred relationships involving `Storage` (e.g. with `Conventions` and `PipelineWorker`) actually correct?**
  _`Storage` has 63 INFERRED edges - model-reasoned connections that need verification._
- **What connects `hybrid-siem` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `App.tsx` be split into smaller, more focused modules?**
  _Cohesion score 0.06761807679238872 - nodes in this community are weakly interconnected._
- **Why does `create_dashboard_router()` connect `create_dashboard_router` to `DetectionEngine`, `Storage`, `test_auth.py`, `notifier.py`, `nl_search.py`, `dashboard_api.py`, `IntelMatcher`, `Conventions`, `_setup_dual_stack`, `_normalize_utc`, `sigma.py`, `baselines.py`, `playbooks.py`, `explainer.py`, `DeviceContext`, `_refresh_incident_record`, `execute_dsl_search`, `._row_to_device`, `parse_iocs_csv`, `create_dashboard_app`, `replay_historical_rule`?**
  _High betweenness centrality (0.055) - this node is a cross-community bridge._
- **Are the 8 inferred relationships involving `create_dashboard_router()` (e.g. with `CaseValidationError` and `_bind_runtime()`) actually correct?**
  _`create_dashboard_router()` has 8 INFERRED edges - model-reasoned connections that need verification._
- **Should `test_opensearch_adapter_and_pipeline_worker` be split into smaller, more focused modules?**
  _Cohesion score 0.07897793263646923 - nodes in this community are weakly interconnected._