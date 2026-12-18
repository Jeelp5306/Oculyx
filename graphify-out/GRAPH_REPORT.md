# Graph Report - siem dashboard  (2026-12-17)

## Corpus Check
- 131 files · ~160,533 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 8 file(s) not represented in the graph (top: .xml 4, (none) 2, .rules 1)

## Summary
- 2447 nodes · 7772 edges · 102 communities (83 shown, 19 thin omitted)
- Extraction: 88% EXTRACTED · 12% INFERRED · 0% AMBIGUOUS · INFERRED: 954 edges (avg confidence: 0.9)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `f5a87e5e`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- App.tsx
- test_e2e_v1.py
- playbooks.py
- frontend
- SiemStore
- outputs
- outputs
- Severity
- create_agent_router
- DeviceInfo
- create_agent_app
- Storage
- package.json
- typing
- types.ts
- create_dashboard_router
- storage.py
- baselines.py
- sigma.py
- test_review_regressions.py
- dashboard_api.py
- compilerOptions
- verify_client_cert
- redact_connector
- DeviceOS
- schema.py
- _format_utc_iso
- ContextPage.tsx
- sources.go
- create_dashboard_app
- DeviceType
- LogExplorerPage.tsx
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
- DetectionPanels.tsx
- Log Schema v1.0
- Delivery Phases
- _normalize_utc
- Conventions
- Test Plan: Hybrid SIEM
- SIEM Dashboard: Feature Specs
- 01. Analyst Experience
- 06. Dashboard UX
- 02. Detection Engine
- 04. India Compliance and Deployment
- 03. Response and Case Management
- 05. Threat Intel and Context
- test_agent_tls.py
- test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history
- IncidentsPage.tsx
- _sort_ts
- triggerBlobDownload
- .enrollAndStart
- SiemCrypto.java
- OverviewPage.tsx
- test_playbooks_cases_notifications.py
- nl_search.py
- test_dashboard_api.py
- inode_linux.go
- test_compliance_and_health.py
- _compile_sigma_condition
- NormalizedEvent
- incidents.py
- SiemService.java
- SystemPage.tsx
- Hybrid SIEM Dashboard (v1 MVP)
- create_dashboard_app
- _compile_condition
- DashboardAPIError
- ForwarderState
- test_nl_search_and_layouts.py
- forwarder_test.go
- auth.py
- dispatch_notification
- WindowsEventRecord
- _agent_base_url
- Config
- .isEnrolled
- testing.T
- SiemHttpClient
- siem-forwarder
- render_dsl_text
- parseSyslogLine
- MutualTLSProtocol
- parse_iocs_csv
- ca.py
- _tenant_safe_rule_id
- _serve_case_report
- parse_assets_csv
- _patch_dpdp_consent

## God Nodes (most connected - your core abstractions)
1. `Storage` - 347 edges
2. `create_dashboard_router()` - 193 edges
3. `NormalizedEvent` - 104 edges
4. `_format_utc_iso()` - 102 edges
5. `resolve_tenant_scope()` - 100 edges
6. `_utc_now()` - 92 edges
7. `Severity` - 89 edges
8. `DeviceOS` - 86 edges
9. `_normalize_utc()` - 76 edges
10. `DashboardAPIError` - 74 edges

## Surprising Connections (you probably didn't know these)
- `Repository Layout` --references--> `OpenSearchAdapter`  [INFERRED]
  README.md → siem/adapters.py
- `Repository Layout` --references--> `InMemoryTopicBus`  [INFERRED]
  README.md → siem/adapters.py
- `Conventions` --references--> `create_agent_router()`  [INFERRED]
  AGENTS.md → siem/agent_api.py
- `Conventions` --references--> `create_agent_app()`  [INFERRED]
  AGENTS.md → siem/agent_api.py
- `Conventions` --references--> `MutualTLSProtocol`  [INFERRED]
  AGENTS.md → siem/agent_tls.py

## Import Cycles
- None detected.

## Communities (102 total, 19 thin omitted)

### Community 0 - "App.tsx"
Cohesion: 0.06
Nodes (38): setActiveTenantId(), setCsrfToken(), setUnauthorizedHandler(), App(), handleLogout(), handleTenantChange(), onKeyDown(), detectSystemTheme() (+30 more)

### Community 1 - "test_e2e_v1.py"
Cohesion: 0.06
Nodes (19): InMemoryTopicBus, KafkaConfig, KafkaEnvelope, OpenSearchAdapter, OpenSearchConfig, TopicProducer, StorageUnavailableError, _b64_cert() (+11 more)

### Community 2 - "playbooks.py"
Cohesion: 0.12
Nodes (16): approve_playbook_run(), check_safety_allowlist(), create_or_update_playbook(), _execute_steps(), _infer_target_type(), _is_rfc5737_doc_ip(), _normalize_user_token(), PlaybookAdapterRegistry (+8 more)

### Community 3 - "frontend"
Cohesion: 0.07
Nodes (27): build, depends_on, environment, networks, ports, volumes, command, depends_on (+19 more)

### Community 4 - "SiemStore"
Cohesion: 0.12
Nodes (4): AndroidLogCollector, Batch, BatchWithSummary, SiemStore

### Community 5 - "outputs"
Cohesion: 0.06
Nodes (32): db, dummy, interval_sec, name, path, rate, read_from_tail, storage.type (+24 more)

### Community 6 - "outputs"
Cohesion: 0.06
Nodes (32): channels, db, dummy, event_data_as_map, interval_sec, name, rate, storage.type (+24 more)

### Community 7 - "Severity"
Cohesion: 0.08
Nodes (28): AlertConflictError, AlertStatus, AlertValidationError, builtin_rules(), DetectionEngine, evaluate_heartbeat_silence(), _max_severity(), Rule (+20 more)

### Community 8 - "create_agent_router"
Cohesion: 0.11
Nodes (14): AgentAPIError, _handle_api_error(), _handle_validation_error(), create_agent_router(), _enforce_rate_limit(), enroll_device(), heartbeat(), ingest_events() (+6 more)

### Community 9 - "DeviceInfo"
Cohesion: 0.12
Nodes (30): DeadLetterRecord, _detect_host_mismatch(), _extract_event_time(), _lookup_userdata(), NormalisationError, _normalise_android(), _normalise_auditd(), _normalise_journald() (+22 more)

### Community 10 - "create_agent_app"
Cohesion: 0.18
Nodes (16): create_agent_app(), InternalCA, test_header_is_ignored_unless_the_app_trusts_a_proxy(), test_s03_csr_subject_and_san_ignored_and_cert_identity_enforced(), _enroll_device(), _make_csr(), test_heartbeat_updates_last_seen_and_agent_version(), test_ingest_accepts_android_security_source() (+8 more)

### Community 11 - "Storage"
Cohesion: 0.05
Nodes (6): _escape_like(), _sanitize_details(), _sanitize_value(), Storage, test_server_create_admin_cli_creates_mssp_admin(), test_f44_sqlite_migration_adds_tenant_id_to_legacy_db()

### Community 12 - "package.json"
Cohesion: 0.10
Nodes (23): dependencies, react@^19.0.0, react-dom@^19.0.0, devDependencies, @types/react@^19.0.0, @types/react-dom@^19.0.0, typescript@^5.7.2, vite@^6.0.3 (+15 more)

### Community 13 - "typing"
Cohesion: 0.08
Nodes (12): _bootstrap_admin_if_needed(), create_agent_server_app(), create_app(), _keep_server_certificate_fresh(), _LazyASGIApp, main(), _open_browser_when_ready(), _resolve_default_ca_dir() (+4 more)

### Community 14 - "types.ts"
Cohesion: 0.05
Nodes (73): ApiError, appendTenantParam(), request(), requestBlob(), CASE_STATUS_LABELS, CASE_STATUSES, ComplianceTab, PlaybookTab (+65 more)

### Community 15 - "create_dashboard_router"
Cohesion: 0.07
Nodes (46): resolve_tenant_scope(), create_dashboard_router(), approve_playbook_run_endpoint(), bulk_enable_sigma(), certin_audit_proof_endpoint(), certin_checklist_endpoint(), certin_summary_endpoint(), create_asset() (+38 more)

### Community 16 - "storage.py"
Cohesion: 0.07
Nodes (21): _decode_search_cursor(), _encode_search_cursor(), EnrollRequest, RenewRequest, configure_persistent_secret_dir(), decrypt_api_key(), encrypt_api_key(), _get_fernet() (+13 more)

### Community 17 - "baselines.py"
Cohesion: 0.16
Nodes (12): _process_and_persist(), _build_anomaly_alert(), _compute_volume_stats(), _enrich_baseline(), evaluate_baselines(), _extract_proc_name(), list_enriched_baselines(), mark_baseline_expected() (+4 more)

### Community 18 - "sigma.py"
Cohesion: 0.14
Nodes (19): RuleStatus, build_mitre_coverage(), bulk_enable_sigma_rules(), _compile_field_expr(), _compile_field_value(), _compile_selection_block(), _compile_single_value(), convert_sigma_doc() (+11 more)

### Community 19 - "test_review_regressions.py"
Cohesion: 0.20
Nodes (22): UserRole, IntelMatcher, _ingest(), test_acknowledged_alert_keeps_triage_while_counting_new_events(), test_admin_role_is_confined_to_its_own_tenant_settings(), test_client_supplied_ids_cannot_overwrite_another_tenants_records(), test_closed_alert_stays_closed_and_next_match_opens_a_new_one(), test_full_login_clears_failures_and_expired_lock_starts_fresh() (+14 more)

### Community 20 - "dashboard_api.py"
Cohesion: 0.08
Nodes (41): AlertUpdateRequest, AssetCreateRequest, AssetUpdateRequest, BaselineEvaluateRequest, BaselineExpectedRequest, CaseCreateRequest, CaseNoteRequest, CaseReportRequest (+33 more)

### Community 21 - "compilerOptions"
Cohesion: 0.11
Nodes (17): compilerOptions, allowImportingTsExtensions, isolatedModules, jsx, lib, module, moduleResolution, noEmit (+9 more)

### Community 22 - "verify_client_cert"
Cohesion: 0.08
Nodes (9): require_client_cert(), CertificateError, CertificateVerificationError, InvalidCSRError, IssuedCertificate, _parse_client_cert(), _signing_hash(), VerifiedClientCert (+1 more)

### Community 23 - "redact_connector"
Cohesion: 0.50
Nodes (3): configure_intel_connector(), list_intel_connectors(), redact_connector()

### Community 24 - "DeviceOS"
Cohesion: 0.26
Nodes (14): Alert, DeviceOS, _enroll_device(), _ingest_gzip(), _login(), _make_csr(), _mk_user(), _setup() (+6 more)

### Community 25 - "schema.py"
Cohesion: 0.14
Nodes (10): compute_event_id(), _truncate_utf8(), _sample_event(), _base_event(), test_clock_skew_flagging_and_utc_normalization(), test_compute_event_id_deterministic_and_utc_canonical(), test_invalid_enum_ip_and_schema_version_rejected(), test_truncation_and_flag_on_raw_and_message() (+2 more)

### Community 27 - "ContextPage.tsx"
Cohesion: 0.07
Nodes (21): DeviceStatusBadge(), EmptyState(), SkeletonRows(), AuditPage(), CompliancePage(), AssetsTab(), ContextPage(), ContextTab (+13 more)

### Community 28 - "sources.go"
Cohesion: 0.23
Nodes (3): execJournalPoller, fakeJournalPoller, JournalPoller

### Community 29 - "create_dashboard_app"
Cohesion: 0.14
Nodes (14): create_user(), ensure_user(), hash_password(), require_roles(), _login_with_mfa(), _setup_app(), test_account_lockout_after_5_failed_logins_and_mfa_expiry(), test_cookie_flags_hashed_storage_and_logout() (+6 more)

### Community 31 - "LogExplorerPage.tsx"
Cohesion: 0.09
Nodes (19): ALLOWED_DSL_FIELDS, ALLOWED_DSL_OPS, filtersToDsl(), formatFilterValue(), LogExplorerPage(), addDslFilter(), handleSaveSearch(), NL_EXAMPLES (+11 more)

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
Cohesion: 0.11
Nodes (28): agent_tls_mode(), auto_flag_dpdp_breaches(), build_certin_checklist(), build_certin_summary(), build_dpdp_controls_matrix(), build_dpdp_inventory(), build_dpdp_summary(), build_ntp_clock_skew_summary() (+20 more)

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

### Community 44 - "DetectionPanels.tsx"
Cohesion: 0.08
Nodes (16): BaselinesPanel(), RuleReplayPanel(), SigmaImporterPanel(), DetectionTab, RulesPage(), SAMPLE_EVENTS_JSON, BaselineAnomalyItem, BaselineEvaluateResponse (+8 more)

### Community 45 - "Log Schema v1.0"
Cohesion: 0.17
Nodes (11): 1. Fields, 2. Actions, 3. Source mapping, 4. event_id, 5. Samples, 6. Parser rules, Android, Linux (+3 more)

### Community 46 - "Delivery Phases"
Cohesion: 0.17
Nodes (11): Delivery Phases, Later, Phase 0: Setup (1 week), Phase 1: One log, end to end (2 weeks), Phase 2: Secure enrolment and Windows (2 weeks), Phase 3: Severity and detection (2 weeks), Phase 4: Dashboard and access control (3 weeks), Phase 5: Hardening and MVP release (2 weeks) (+3 more)

### Community 48 - "_normalize_utc"
Cohesion: 0.13
Nodes (14): _apply_exclusion_to_rule(), _build_fp_exclusion_suggestion(), calculate_sla_due(), CaseError, CaseValidationError, check_sla_breaches(), _collect_linked_alert_ids(), create_case_record() (+6 more)

### Community 49 - "Conventions"
Cohesion: 0.12
Nodes (9): Commands, Conventions, Hybrid SIEM Dashboard — Agent Instructions, Overview, require_csrf(), _enforce_role(), require_session(), _resolve_runtime() (+1 more)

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

### Community 58 - "test_agent_tls.py"
Cohesion: 0.35
Nodes (6): Gateway, gateway(), _key_and_csr(), test_copied_certificate_without_its_key_is_useless(), test_enrolled_device_ingests_over_mtls_and_renews(), test_listener_rejects_plain_http_foreign_certs_and_revoked_devices()

### Community 59 - "test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history"
Cohesion: 0.22
Nodes (3): _make_csr(), test_storage_seeding_ca_persistence_and_invalid_csr(), test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history()

### Community 60 - "IncidentsPage.tsx"
Cohesion: 0.11
Nodes (28): api, AlertDrawer(), handleSaveCommentOrAssign(), loadDetail(), submitUpdate(), EntityDrawer(), eventsToTimeline(), ClickableEntityType (+20 more)

### Community 62 - "triggerBlobDownload"
Cohesion: 0.10
Nodes (17): exportAlertsCsv(), CasesPage(), handleAddNote(), handleApplyExclusion(), handleCreateCase(), handleGenerateReport(), handleUpdateCase(), openCase() (+9 more)

### Community 65 - "OverviewPage.tsx"
Cohesion: 0.10
Nodes (28): normalizeEntityType(), EventsChart(), Timestamp(), THEME_OPTIONS, TopBar(), DEFAULT_PERSONA_WIDGETS, defaultWidgetConfig(), mergeSavedWidgets() (+20 more)

### Community 66 - "test_playbooks_cases_notifications.py"
Cohesion: 0.27
Nodes (7): playbook_matches_trigger(), _login(), _mk_user(), test_cases_sla_breach_notification_fp_exclusion_and_reports(), _transport(), test_notifications_throttling_telegram_ack_rbac_and_tenant_isolation(), test_playbook_allowlist_dry_run_approval_and_rollback()

### Community 67 - "nl_search.py"
Cohesion: 0.06
Nodes (19): AbuseIPDBConnector, AlienVaultOTXConnector, build_threat_map(), GeoResolver, IntelConnector, MISPConnector, VirusTotalConnector, _add_filter() (+11 more)

### Community 68 - "test_dashboard_api.py"
Cohesion: 0.45
Nodes (8): _login(), _make_event(), _setup_env(), test_t09_alert_grouping_workflow_optimistic_locking_and_detail(), test_t10_stats_match_stored_events_and_alerts(), test_t11_and_s02_event_search_filters_cursor_pagination_and_plain_text_q(), test_t12_device_tokens_device_health_and_silent_device_alert(), test_t16_custom_rules_crud_replay_and_audit()

### Community 70 - "test_compliance_and_health.py"
Cohesion: 0.42
Nodes (8): _enroll_device(), _login(), _make_csr(), _mk_user(), _setup_apps(), test_f41_dpdp_personal_data_severity_boost_breach_workflow_consents_and_export(), test_f42_certin_countdown_report_checklist_ntp_and_audit_hash_chain_tamper(), test_f43_health_setup_wizard_rbac_and_tenant_isolation()

### Community 71 - "_compile_sigma_condition"
Cohesion: 0.86
Nodes (7): _compile_sigma_condition(), consume(), parse_and(), parse_not(), parse_or(), parse_primary(), peek()

### Community 72 - "NormalizedEvent"
Cohesion: 0.08
Nodes (18): Repository Layout, PipelineResult, PipelineWorker, AlertHistoryEntry, _compute_group_key(), DetectionResult, DeviceContext, _event_matches_exclusions() (+10 more)

### Community 73 - "incidents.py"
Cohesion: 0.07
Nodes (30): _call_local_llm(), explain_alert(), explain_incident(), _parse_llm_json(), _redact_event_preview(), redact_payload(), redact_text(), _static_alert_explanation() (+22 more)

### Community 75 - "SystemPage.tsx"
Cohesion: 0.21
Nodes (8): AVAILABLE_WIZARD_SOURCES, HealthTab(), SystemPage(), SystemTab, WizardTab(), SetupWizardState, SystemHealthResponse, formatBytes()

### Community 76 - "Hybrid SIEM Dashboard (v1 MVP)"
Cohesion: 0.29
Nodes (6): Agent Setup, Agent TLS, Docker Compose Stack, Hybrid SIEM Dashboard (v1 MVP + v2 SOC & India Compliance), Local Setup & Run, Test & Verification Commands

### Community 77 - "create_dashboard_app"
Cohesion: 0.14
Nodes (12): error_payload(), request_id(), create_dashboard_app(), _handle_api_error(), _handle_tenant_ownership(), _handle_validation_error(), TenantOwnershipError, _login() (+4 more)

### Community 78 - "_compile_condition"
Cohesion: 0.21
Nodes (18): _compile_condition(), consume(), parse_and(), parse_not(), parse_or(), parse_predicate(), _cmp(), _contains() (+10 more)

### Community 79 - "DashboardAPIError"
Cohesion: 0.06
Nodes (35): DashboardAPIError, add_case_note_endpoint(), add_playbook_allowlist_endpoint(), add_rule_exclusion(), certin_report_endpoint(), create_case_endpoint(), create_playbook_endpoint(), create_rule() (+27 more)

### Community 80 - "ForwarderState"
Cohesion: 0.11
Nodes (10): newDefaultForwarder(), newForwarder(), newDefaultForwarder(), newForwarder(), TestTailCompleteLinesHandlesPartialLinesAndTruncation(), tailCompleteLines(), ChannelPoller, FileCursor (+2 more)

### Community 81 - "test_nl_search_and_layouts.py"
Cohesion: 0.31
Nodes (6): _login(), _mk_user(), _seed_events(), test_dsl_validation_injection_rejection_and_llm(), test_nl_search_24_phrases_accuracy(), test_tenant_isolation_saved_searches_and_layouts()

### Community 82 - "forwarder_test.go"
Cohesion: 0.10
Nodes (7): TestConfigFallsBackToDefaultsWhenMissing(), TestPlainHTTPServerURLIsRejected(), extractJournalMessage(), normalizeJournalRecord(), enrollRequest, enrollResponse, renewRequest

### Community 83 - "auth.py"
Cohesion: 0.12
Nodes (12): SlidingWindowRateLimiter, _check_lockout(), _cookie_secure(), create_auth_router(), login(), logout(), _rate_limit(), verify_mfa() (+4 more)

### Community 84 - "dispatch_notification"
Cohesion: 0.13
Nodes (15): check_case_sla_endpoint(), _notify_breach(), create_notification_channel_endpoint(), create_notification_rule_endpoint(), list_notification_channels_endpoint(), send_notification_endpoint(), update_notification_channel_endpoint(), _build_channel_payload() (+7 more)

### Community 85 - "WindowsEventRecord"
Cohesion: 0.11
Nodes (16): buildSummaryMessage(), parseWindowsEventXML(), TestLiveWindowsEventLogProbe(), TestParseWindowsEventXMLFormats(), evtClose(), evtRenderXML(), latestChannelRecordID(), pollWindowsChannel() (+8 more)

### Community 86 - "_agent_base_url"
Cohesion: 0.40
Nodes (3): _agent_base_url(), get_setup_wizard_endpoint(), update_setup_wizard_endpoint()

### Community 87 - "Config"
Cohesion: 0.21
Nodes (21): defaultConfig(), finalizeConfig(), loadConfig(), loadConfigOrDefault(), resolveAgentPath(), buildHTTPClient(), certPaths(), enrollDevice() (+13 more)

### Community 89 - "testing.T"
Cohesion: 0.22
Nodes (8): newTestCA(), TestEnrolmentFailsWhenServerCertificateIsNotFromOurCA(), TestMissingCAFileFailsWithoutFallingBackToSystemRoots(), TestForwarderSupportsJournaldAndSyslogPlusAuditdOverMTLS(), loadState(), stateFilePath(), TestForwarderEnrollIngestHeartbeatAndBookmarks(), testCA

### Community 93 - "render_dsl_text"
Cohesion: 0.33
Nodes (5): create_saved_search_endpoint(), dsl_search_endpoint(), list_saved_searches_endpoint(), nl_search_endpoint(), render_dsl_text()

### Community 94 - "parseSyslogLine"
Cohesion: 0.50
Nodes (4): TestParseSyslogLineAcrossDistroFormats(), busyboxSeverityPriority(), parseISO8601Timestamp(), parseSyslogLine()

### Community 96 - "parse_iocs_csv"
Cohesion: 0.40
Nodes (3): import_intel(), parse_iocs_csv(), parse_stix_bundle()

### Community 97 - "ca.py"
Cohesion: 0.12
Nodes (9): default_server_names(), ensure_server_certificate(), _is_reusable(), _to_general_name(), uvicorn_tls_options(), build_agent_server_config(), test_live_ssl_context_reloads_after_server_certificate_reissue(), test_proxy_mode_is_explicit_and_binds_loopback() (+1 more)

### Community 99 - "_serve_case_report"
Cohesion: 0.67
Nodes (3): get_case_report_endpoint(), post_case_report_endpoint(), _serve_case_report()

### Community 101 - "_patch_dpdp_consent"
Cohesion: 0.67
Nodes (3): _patch_dpdp_consent(), update_dpdp_consent_body_endpoint(), update_dpdp_consent_endpoint()

## Knowledge Gaps
- **2 isolated node(s):** `siem-forwarder`, `hybrid-siem`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 805 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **19 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Storage` connect `Storage` to `test_e2e_v1.py`, `playbooks.py`, `Severity`, `create_agent_router`, `DeviceInfo`, `create_agent_app`, `typing`, `create_dashboard_router`, `storage.py`, `baselines.py`, `sigma.py`, `test_review_regressions.py`, `dashboard_api.py`, `verify_client_cert`, `DeviceOS`, `schema.py`, `_format_utc_iso`, `create_dashboard_app`, `DeviceType`, `_normalize_utc`, `_normalize_utc`, `Conventions`, `test_agent_tls.py`, `test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history`, `_sort_ts`, `test_playbooks_cases_notifications.py`, `nl_search.py`, `test_dashboard_api.py`, `test_compliance_and_health.py`, `NormalizedEvent`, `incidents.py`, `create_dashboard_app`, `test_nl_search_and_layouts.py`, `auth.py`, `dispatch_notification`, `ca.py`, `_tenant_safe_rule_id`?**
  _High betweenness centrality (0.163) - this node is a cross-community bridge._
- **Are the 99 inferred relationships involving `Storage` (e.g. with `Conventions` and `PipelineWorker`) actually correct?**
  _`Storage` has 99 INFERRED edges - model-reasoned connections that need verification._
- **What connects `siem-forwarder`, `hybrid-siem` to the rest of the system?**
  _2 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `App.tsx` be split into smaller, more focused modules?**
  _Cohesion score 0.06015037593984962 - nodes in this community are weakly interconnected._
- **Why does `create_dashboard_router()` connect `create_dashboard_router` to `playbooks.py`, `Severity`, `Storage`, `storage.py`, `baselines.py`, `sigma.py`, `test_review_regressions.py`, `dashboard_api.py`, `redact_connector`, `DeviceOS`, `create_dashboard_app`, `DeviceType`, `_normalize_utc`, `_normalize_utc`, `_sort_ts`, `nl_search.py`, `NormalizedEvent`, `incidents.py`, `create_dashboard_app`, `_compile_condition`, `DashboardAPIError`, `auth.py`, `dispatch_notification`, `_agent_base_url`, `render_dsl_text`, `parse_iocs_csv`, `_serve_case_report`, `parse_assets_csv`, `_patch_dpdp_consent`?**
  _High betweenness centrality (0.061) - this node is a cross-community bridge._
- **Are the 19 inferred relationships involving `create_dashboard_router()` (e.g. with `UserRole` and `CaseValidationError`) actually correct?**
  _`create_dashboard_router()` has 19 INFERRED edges - model-reasoned connections that need verification._
- **Should `test_e2e_v1.py` be split into smaller, more focused modules?**
  _Cohesion score 0.06453634085213032 - nodes in this community are weakly interconnected._