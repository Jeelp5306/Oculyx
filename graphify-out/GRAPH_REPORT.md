# Graph Report - siem dashboard  (2026-12-13)

## Corpus Check
- 77 files · ~76,654 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 4 file(s) not represented in the graph (top: (none) 2, .rules 1, .lock 1)

## Summary
- 1320 nodes · 3821 edges · 61 communities (55 shown, 6 thin omitted)
- Extraction: 89% EXTRACTED · 11% INFERRED · 0% AMBIGUOUS · INFERRED: 420 edges (avg confidence: 0.91)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `03786eaa`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- App.tsx
- test_opensearch_adapter_and_pipeline_worker
- detection.py
- frontend
- compute_event_id
- outputs
- outputs
- Severity
- create_agent_router
- normaliser.py
- DeviceOS
- InternalCA
- package.json
- server.py
- test_auth.py
- create_dashboard_router
- auth.py
- _read_json_array_body
- _compile_condition
- test_e2e_v1.py
- dashboard_api.py
- compilerOptions
- Storage
- IntelMatcher
- Alert
- Action
- parse_iocs_csv
- _make_event
- verify_client_cert
- create_dashboard_app
- agent_api.py
- Hybrid SIEM Dashboard (v1 MVP)
- 4. Playbooks
- 4. Screens
- enroll.sh
- hybrid-siem
- 3. Rules
- redact_connector
- Agent Setup Guide
- API Specification v1
- Product Requirements Document: Hybrid SIEM Dashboard
- Architecture: Hybrid SIEM
- Architecture: Hybrid SIEM
- Log Schema v1.0
- Delivery Phases
- _setup_dual_stack
- DetectionEngine
- Hybrid SIEM Dashboard — Agent Instructions
- Test Plan: Hybrid SIEM
- SIEM Dashboard: Feature Specs
- 01. Analyst Experience
- 06. Dashboard UX
- 02. Detection Engine
- 04. India Compliance and Deployment
- 03. Response and Case Management
- 05. Threat Intel and Context
- ._apply_safety_limits_and_flags
- ._evaluate_custom_rule
- _parse_utc_param

## God Nodes (most connected - your core abstractions)
1. `Storage` - 174 edges
2. `create_dashboard_router()` - 69 edges
3. `NormalizedEvent` - 65 edges
4. `DeviceOS` - 64 edges
5. `Severity` - 59 edges
6. `DetectionEngine` - 56 edges
7. `Alert` - 53 edges
8. `_format_utc_iso()` - 47 edges
9. `Action` - 45 edges
10. `_normalize_utc()` - 45 edges

## Surprising Connections (you probably didn't know these)
- `Conventions` --references--> `create_agent_app()`  [INFERRED]
  AGENTS.md → siem/agent_api.py
- `Conventions` --references--> `redact_text()`  [INFERRED]
  AGENTS.md → siem/explainer.py
- `Conventions` --references--> `redact_payload()`  [INFERRED]
  AGENTS.md → siem/explainer.py
- `Conventions` --references--> `group_alerts_into_incidents()`  [INFERRED]
  AGENTS.md → siem/incidents.py
- `Conventions` --references--> `Storage`  [INFERRED]
  AGENTS.md → siem/storage.py

## Import Cycles
- None detected.

## Communities (61 total, 6 thin omitted)

### Community 0 - "App.tsx"
Cohesion: 0.07
Nodes (67): api, ApiError, request(), setCsrfToken(), setUnauthorizedHandler(), App(), EMPTY_LOG_FILTERS, AlertDrawer() (+59 more)

### Community 1 - "test_opensearch_adapter_and_pipeline_worker"
Cohesion: 0.08
Nodes (10): InMemoryTopicBus, KafkaEnvelope, OpenSearchAdapter, PipelineResult, PipelineWorker, TopicConsumer, TopicProducer, StorageUnavailableError (+2 more)

### Community 2 - "detection.py"
Cohesion: 0.10
Nodes (13): adjust_severity_for_asset(), AlertConflictError, AlertHistoryEntry, AlertStatus, AlertValidationError, escalate_crown_jewel(), _match_r001(), _match_r004() (+5 more)

### Community 3 - "frontend"
Cohesion: 0.04
Nodes (44): build, depends_on, environment, networks, ports, volumes, POSTGRES_DB, POSTGRES_PASSWORD_FILE (+36 more)

### Community 4 - "compute_event_id"
Cohesion: 0.18
Nodes (10): compute_event_id(), NormalizedEvent, _sample_event(), _base_event(), test_clock_skew_flagging_and_utc_normalization(), test_compute_event_id_deterministic_and_utc_canonical(), test_invalid_enum_ip_and_schema_version_rejected(), test_truncation_and_flag_on_raw_and_message() (+2 more)

### Community 5 - "outputs"
Cohesion: 0.06
Nodes (32): db, dummy, interval_sec, name, path, rate, read_from_tail, storage.type (+24 more)

### Community 6 - "outputs"
Cohesion: 0.06
Nodes (32): channels, db, dummy, event_data_as_map, interval_sec, name, rate, storage.type (+24 more)

### Community 7 - "Severity"
Cohesion: 0.34
Nodes (16): Action, Category, ProcessInfo, Severity, _make_event(), test_a01_r001_windows_audit_log_cleared(), test_a02_t08_r002_threshold_case_insensitive_and_window(), test_a03_r003_failed_logins_followed_by_success() (+8 more)

### Community 8 - "create_agent_router"
Cohesion: 0.11
Nodes (10): Conventions, AgentAPIError, create_agent_router(), _enforce_rate_limit(), enroll_device(), heartbeat(), renew_certificate(), EnrollRequest (+2 more)

### Community 9 - "normaliser.py"
Cohesion: 0.30
Nodes (12): _detect_host_mismatch(), _extract_event_time(), _lookup_userdata(), NormalisationError, _normalise_auditd(), _normalise_journald(), _normalise_windows(), _parse_timestamp() (+4 more)

### Community 10 - "DeviceOS"
Cohesion: 0.22
Nodes (13): create_agent_app(), DeviceOS, _enroll_device(), _make_csr(), test_heartbeat_updates_last_seen_and_agent_version(), test_ingest_and_heartbeat_require_valid_non_revoked_cert(), test_ingest_validation_errors(), test_rate_limiting_returns_429_with_retry_after() (+5 more)

### Community 11 - "InternalCA"
Cohesion: 0.17
Nodes (7): InternalCA, IssuedCertificate, test_surface_separation_between_dashboard_and_agent_apps(), _make_csr(), test_s03_csr_subject_and_san_ignored_and_cert_identity_enforced(), test_storage_seeding_ca_persistence_and_invalid_csr(), test_t01_enroll_reuse_expired_renew_and_revoke_preserves_history()

### Community 12 - "package.json"
Cohesion: 0.10
Nodes (23): dependencies, react@^19.0.0, react-dom@^19.0.0, devDependencies, @types/react@^19.0.0, @types/react-dom@^19.0.0, typescript@^5.7.2, vite@^6.0.3 (+15 more)

### Community 13 - "server.py"
Cohesion: 0.10
Nodes (7): create_agent_server_app(), create_app(), _LazyASGIApp, main(), _serve_dual(), test_cookie_secure_env_override_for_local_http(), test_server_serves_static_frontend_without_shadowing_v1()

### Community 14 - "test_auth.py"
Cohesion: 0.16
Nodes (12): create_user(), ensure_user(), hash_password(), require_roles(), _login_with_mfa(), _setup_app(), test_account_lockout_after_5_failed_logins_and_mfa_expiry(), test_cookie_flags_hashed_storage_and_logout() (+4 more)

### Community 15 - "create_dashboard_router"
Cohesion: 0.10
Nodes (33): DashboardAPIError, resolve_tenant_scope(), create_dashboard_router(), create_asset(), create_device_token(), create_ioc(), create_rule(), create_tenant() (+25 more)

### Community 16 - "auth.py"
Cohesion: 0.10
Nodes (16): SlidingWindowRateLimiter, _check_lockout(), _cookie_secure(), create_auth_router(), login(), logout(), _rate_limit(), verify_mfa() (+8 more)

### Community 17 - "_read_json_array_body"
Cohesion: 0.27
Nodes (6): _handle_api_error(), _handle_validation_error(), _error_payload(), extract_client_cert(), _read_json_array_body(), _request_id()

### Community 18 - "_compile_condition"
Cohesion: 0.23
Nodes (16): _compile_condition(), consume(), parse_and(), parse_not(), parse_or(), parse_predicate(), _cmp(), _contains() (+8 more)

### Community 19 - "test_e2e_v1.py"
Cohesion: 0.16
Nodes (3): CertificateError, CertificateVerificationError, InvalidCSRError

### Community 20 - "dashboard_api.py"
Cohesion: 0.20
Nodes (14): AlertUpdateRequest, AssetCreateRequest, AssetUpdateRequest, ConnectorUpdateRequest, DeviceTokenRequest, IncidentMergeRequest, IncidentSplitRequest, IncidentUpdateRequest (+6 more)

### Community 21 - "compilerOptions"
Cohesion: 0.11
Nodes (17): compilerOptions, allowImportingTsExtensions, isolatedModules, jsx, lib, module, moduleResolution, noEmit (+9 more)

### Community 22 - "Storage"
Cohesion: 0.05
Nodes (10): evaluate_silent_devices(), _format_utc_iso(), compute_device_status(), _escape_like(), _sanitize_details(), _sanitize_value(), _sort_ts(), Storage (+2 more)

### Community 23 - "IntelMatcher"
Cohesion: 0.07
Nodes (19): AbuseIPDBConnector, AlienVaultOTXConnector, build_threat_map(), _extract_event_indicators(), GeoResolver, IntelConnector, IntelMatcher, MISPConnector (+11 more)

### Community 24 - "Alert"
Cohesion: 0.05
Nodes (47): ingest_events(), UserRole, Alert, _max_severity(), _call_local_llm(), explain_alert(), explain_incident(), _parse_llm_json() (+39 more)

### Community 25 - "Action"
Cohesion: 0.18
Nodes (12): DeadLetterRecord, normalize_batch(), normalize_record(), test_auditd_normalisation(), test_device_identity_never_trusted_from_payload_and_flags_mismatch(), test_journald_prevents_program_spoofing_from_message_text(), test_journald_sshd_and_sshd_session_variants(), test_journald_useradd_usermod_gpasswd_and_priority_mapping() (+4 more)

### Community 26 - "parse_iocs_csv"
Cohesion: 0.22
Nodes (5): import_assets(), import_intel(), parse_assets_csv(), parse_iocs_csv(), parse_stix_bundle()

### Community 27 - "_make_event"
Cohesion: 0.44
Nodes (8): _login(), _make_event(), _setup_env(), test_t09_alert_grouping_workflow_optimistic_locking_and_detail(), test_t10_stats_match_stored_events_and_alerts(), test_t11_and_s02_event_search_filters_cursor_pagination_and_plain_text_q(), test_t12_device_tokens_device_health_and_silent_device_alert(), test_t16_custom_rules_crud_replay_and_audit()

### Community 28 - "verify_client_cert"
Cohesion: 0.18
Nodes (5): require_client_cert(), _parse_client_cert(), _signing_hash(), VerifiedClientCert, verify_client_cert()

### Community 29 - "create_dashboard_app"
Cohesion: 0.39
Nodes (5): error_payload(), request_id(), create_dashboard_app(), _handle_api_error(), _handle_validation_error()

### Community 30 - "agent_api.py"
Cohesion: 0.12
Nodes (8): _decode_search_cursor(), _encode_search_cursor(), OpenSearchConfig, DeviceType, decrypt_api_key(), _get_fernet(), _decode_event_cursor(), _encode_event_cursor()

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

### Community 39 - "redact_connector"
Cohesion: 0.33
Nodes (4): configure_intel_connector(), list_intel_connectors(), encrypt_api_key(), redact_connector()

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
Cohesion: 0.25
Nodes (11): KafkaConfig, _b64_cert(), _dash_login(), _gzip_json(), _make_rsa_csr(), _mint_and_enroll(), _setup_dual_stack(), test_e2e_attack_scenarios_a01_through_a07() (+3 more)

### Community 48 - "DetectionEngine"
Cohesion: 0.09
Nodes (11): Repository Layout, builtin_rules(), DetectionEngine, DetectionResult, DeviceContext, evaluate_heartbeat_silence(), replay_rule(), Rule (+3 more)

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

### Community 60 - "_parse_utc_param"
Cohesion: 0.50
Nodes (3): get_stats(), search_events(), _parse_utc_param()

## Knowledge Gaps
- **1 isolated node(s):** `hybrid-siem`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 529 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **6 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Storage` connect `Storage` to `test_opensearch_adapter_and_pipeline_worker`, `create_agent_router`, `DeviceOS`, `InternalCA`, `server.py`, `test_auth.py`, `create_dashboard_router`, `auth.py`, `_setup_dual_stack`, `test_e2e_v1.py`, `dashboard_api.py`, `IntelMatcher`, `Alert`, `_make_event`, `verify_client_cert`, `create_dashboard_app`, `agent_api.py`?**
  _High betweenness centrality (0.132) - this node is a cross-community bridge._
- **Are the 31 inferred relationships involving `Storage` (e.g. with `Conventions` and `PipelineWorker`) actually correct?**
  _`Storage` has 31 INFERRED edges - model-reasoned connections that need verification._
- **What connects `hybrid-siem` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `App.tsx` be split into smaller, more focused modules?**
  _Cohesion score 0.06761807679238872 - nodes in this community are weakly interconnected._
- **Why does `create_dashboard_router()` connect `create_dashboard_router` to `redact_connector`, `test_auth.py`, `auth.py`, `DetectionEngine`, `dashboard_api.py`, `Storage`, `IntelMatcher`, `Alert`, `parse_iocs_csv`, `_parse_utc_param`, `create_dashboard_app`?**
  _High betweenness centrality (0.035) - this node is a cross-community bridge._
- **Are the 4 inferred relationships involving `create_dashboard_router()` (e.g. with `UserRole` and `_bind_runtime()`) actually correct?**
  _`create_dashboard_router()` has 4 INFERRED edges - model-reasoned connections that need verification._
- **Should `test_opensearch_adapter_and_pipeline_worker` be split into smaller, more focused modules?**
  _Cohesion score 0.07897793263646923 - nodes in this community are weakly interconnected._