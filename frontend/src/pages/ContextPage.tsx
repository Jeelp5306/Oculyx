import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api/client';
import { EntityLink, normalizeEntityType } from '../components/EntityLink';
import { SeverityBadge } from '../components/SeverityBadge';
import { EmptyState, ErrorState, SkeletonRows } from '../components/StateBlocks';
import { Timestamp } from '../components/Timestamp';
import type {
  AssetDetail,
  AssetRecord,
  IntelConnectorRecord,
  IOCRecord,
  Severity,
  ThreatMapLocation,
  ThreatMapResponse,
  UserRole,
} from '../types';
import { canMutateAdmin, canMutateAnalyst } from '../utils/format';

type ContextTab = 'assets' | 'intel' | 'map';

const SAMPLE_ASSETS_CSV = `hostname,ips,owner,os,asset_type,environment,criticality,tags,holds_personal_data
dc-01,10.0.1.10,it-infra,windows,domain_controller,prod,5,dc;protected,false
hr-db-01,10.0.2.25,people-ops,linux,server,prod,5,personal-data;dpdp,true`;

const SAMPLE_IOCS_CSV = `indicator_type,indicator,source,confidence,tags
ip,203.0.113.99,abuseipdb,95,scanner;bruteforce
domain,evil-c2.example,otx,88,c2`;

function projectLonLat(lon: number, lat: number): { x: number; y: number } {
  const x = ((lon + 180) / 360) * 800;
  const y = ((90 - lat) / 180) * 380;
  return {
    x: Math.max(12, Math.min(788, x)),
    y: Math.max(12, Math.min(368, y)),
  };
}

export function ContextPage({
  userRole,
  refreshTick,
}: {
  userRole: UserRole;
  refreshTick: number;
}) {
  const [tab, setTab] = useState<ContextTab>('assets');
  const canMutate = canMutateAnalyst(userRole);
  const isAdmin = canMutateAdmin(userRole);

  return (
    <div className="stack-lg">
      <div className="page-head">
        <div>
          <h1>Context: Assets, Threat Intel &amp; Attack Map</h1>
          <p className="muted">
            Asset criticality &amp; DPDP personal-data inventory, IOC feeds/connectors, and aggregated GeoIP attack map.
          </p>
        </div>
        <div className="segmented" role="tablist" aria-label="Context views">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'assets'}
            className={`seg-btn ${tab === 'assets' ? 'seg-btn-active' : ''}`}
            onClick={() => setTab('assets')}
          >
            Assets
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'intel'}
            className={`seg-btn ${tab === 'intel' ? 'seg-btn-active' : ''}`}
            onClick={() => setTab('intel')}
          >
            Threat Intel
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'map'}
            className={`seg-btn ${tab === 'map' ? 'seg-btn-active' : ''}`}
            onClick={() => setTab('map')}
          >
            Geo Attack Map
          </button>
        </div>
      </div>

      {tab === 'assets' ? <AssetsTab canMutate={canMutate} refreshTick={refreshTick} /> : null}
      {tab === 'intel' ? (
        <ThreatIntelTab canMutate={canMutate} isAdmin={isAdmin} refreshTick={refreshTick} />
      ) : null}
      {tab === 'map' ? <ThreatMapTab refreshTick={refreshTick} /> : null}
    </div>
  );
}

function AssetsTab({ canMutate, refreshTick }: { canMutate: boolean; refreshTick: number }) {
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const [unknownOnly, setUnknownOnly] = useState(false);
  const [envFilter, setEnvFilter] = useState('');
  const [minCrit, setMinCrit] = useState('');
  const [searchQ, setSearchQ] = useState('');

  const [editing, setEditing] = useState<AssetRecord | null>(null);
  const [creating, setCreating] = useState(false);
  const [hostname, setHostname] = useState('');
  const [ips, setIps] = useState('');
  const [owner, setOwner] = useState('');
  const [osName, setOsName] = useState('linux');
  const [assetType, setAssetType] = useState('server');
  const [environment, setEnvironment] = useState('prod');
  const [criticality, setCriticality] = useState(3);
  const [tags, setTags] = useState('');
  const [holdsPii, setHoldsPii] = useState(false);
  const [isKnown, setIsKnown] = useState(true);

  const [csvOpen, setCsvOpen] = useState(false);
  const [csvText, setCsvText] = useState(SAMPLE_ASSETS_CSV);
  const [detail, setDetail] = useState<AssetDetail | null>(null);

  const loadAssets = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getAssets({
        unknown_only: unknownOnly,
        environment: envFilter || undefined,
        min_criticality: minCrit ? Number(minCrit) : undefined,
        q: searchQ || undefined,
      });
      setAssets(res.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load assets.');
    } finally {
      setLoading(false);
    }
  }, [unknownOnly, envFilter, minCrit, searchQ]);

  useEffect(() => {
    loadAssets();
  }, [loadAssets, refreshTick]);

  function openNew() {
    setEditing(null);
    setCreating(true);
    setHostname('');
    setIps('');
    setOwner('');
    setOsName('linux');
    setAssetType('server');
    setEnvironment('prod');
    setCriticality(3);
    setTags('');
    setHoldsPii(false);
    setIsKnown(true);
  }

  function openEdit(a: AssetRecord) {
    setCreating(false);
    setEditing(a);
    setHostname(a.hostname);
    setIps(a.ips.join(', '));
    setOwner(a.owner ?? '');
    setOsName(a.os);
    setAssetType(a.asset_type);
    setEnvironment(a.environment);
    setCriticality(a.criticality);
    setTags(a.tags.join(', '));
    setHoldsPii(a.holds_personal_data);
    setIsKnown(a.is_known);
  }

  async function handleSaveAsset(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setMsg(null);
    const payload = {
      hostname: hostname.trim(),
      ips: ips
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      owner: owner.trim() || null,
      os: osName.trim() || 'unknown',
      asset_type: assetType,
      environment,
      criticality,
      tags: tags
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      holds_personal_data: holdsPii,
      is_known: isKnown,
    };
    try {
      if (creating) {
        await api.createAsset(payload);
        setMsg(`Saved asset '${payload.hostname}'.`);
      } else if (editing) {
        await api.updateAsset(editing.id, payload);
        setMsg(`Updated asset '${payload.hostname}'.`);
      }
      setCreating(false);
      setEditing(null);
      await loadAssets();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to save asset.');
    }
  }

  async function handleQuickTogglePii(a: AssetRecord) {
    setError(null);
    try {
      await api.updateAsset(a.id, { holds_personal_data: !a.holds_personal_data });
      await loadAssets();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update DPDP flag.');
    }
  }

  async function handleImportCsv(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const res = await api.importAssetsCsv(csvText);
      setCsvOpen(false);
      setMsg(`Imported ${res.imported} asset(s) from CSV.`);
      await loadAssets();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'CSV import failed.');
    }
  }

  async function openDetail(id: string) {
    try {
      setDetail(await api.getAssetDetail(id));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load asset detail.');
    }
  }

  return (
    <div className="stack-lg">
      <section className="panel stack-md">
        <div className="panel-head" style={{ marginBottom: 0 }}>
          <h2>Asset Inventory ({assets.length})</h2>
          {canMutate ? (
            <div className="row-actions">
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setCsvOpen(true)}>
                Import CSV
              </button>
              <button type="button" className="btn btn-primary btn-sm" onClick={openNew}>
                Add Asset
              </button>
            </div>
          ) : null}
        </div>
        <div className="filter-grid">
          <div className="field">
            <label htmlFor="ast-q">Search hostname / owner / tag</label>
            <input
              id="ast-q"
              value={searchQ}
              onChange={(e) => setSearchQ(e.target.value)}
              placeholder="dc-01 or hr..."
            />
          </div>
          <div className="field">
            <label htmlFor="ast-env">Environment</label>
            <select id="ast-env" value={envFilter} onChange={(e) => setEnvFilter(e.target.value)}>
              <option value="">All</option>
              <option value="prod">prod</option>
              <option value="staging">staging</option>
              <option value="test">test</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="ast-crit">Min Criticality</label>
            <select id="ast-crit" value={minCrit} onChange={(e) => setMinCrit(e.target.value)}>
              <option value="">Any (1–5)</option>
              <option value="5">5 (Crown Jewel)</option>
              <option value="4">4+</option>
              <option value="3">3+</option>
            </select>
          </div>
          <div className="field checkbox-field">
            <label htmlFor="ast-unknown">
              <input
                id="ast-unknown"
                type="checkbox"
                checked={unknownOnly}
                onChange={(e) => setUnknownOnly(e.target.checked)}
              />{' '}
              Unknown / auto-discovered only
            </label>
          </div>
        </div>
      </section>

      {error ? (
        <div className="form-error" role="alert">
          {error}
        </div>
      ) : null}
      {msg ? <div className="token-box">{msg}</div> : null}

      <section className="panel">
        {loading && assets.length === 0 ? (
          <SkeletonRows rows={5} />
        ) : assets.length === 0 ? (
          <EmptyState
            title="No assets match filters"
            description="Add assets manually, import a CSV, or ingest logs to auto-discover unknown endpoints."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Hostname</th>
                  <th>IPs</th>
                  <th>Criticality</th>
                  <th>DPDP Personal Data</th>
                  <th>Type / Env</th>
                  <th>Owner</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {assets.map((a) => (
                  <tr key={a.id} className={!a.is_known ? 'expanded-row' : undefined}>
                    <td>
                      <EntityLink type="host" value={a.hostname} />
                      <div className="muted small-meta">{a.os}</div>
                    </td>
                    <td>
                      <div className="badge-row">
                        {a.ips.length > 0
                          ? a.ips.map((ip) => <EntityLink key={ip} type="ip" value={ip} />)
                          : '—'}
                      </div>
                    </td>
                    <td>
                      <span
                        className={`status-pill ${
                          a.criticality >= 5
                            ? 'status-revoked'
                            : a.criticality >= 4
                              ? 'status-offline'
                              : ''
                        }`}
                      >
                        {a.criticality}/5
                      </span>
                    </td>
                    <td>
                      {canMutate ? (
                        <button
                          type="button"
                          className={`status-pill ${a.holds_personal_data ? 'status-delayed' : ''}`}
                          onClick={() => handleQuickTogglePii(a)}
                          title="Toggle DPDP personal-data tag"
                        >
                          {a.holds_personal_data ? 'Holds PII (DPDP)' : 'No PII'}
                        </button>
                      ) : (
                        <span className="status-pill">
                          {a.holds_personal_data ? 'Holds PII (DPDP)' : 'No PII'}
                        </span>
                      )}
                    </td>
                    <td className="mono">
                      {a.asset_type} · {a.environment}
                    </td>
                    <td className="mono">{a.owner || 'Unassigned'}</td>
                    <td>
                      {!a.is_known ? (
                        <span className="flag-pill">Unknown Asset</span>
                      ) : (
                        <span className="status-pill status-online">Inventoried</span>
                      )}
                    </td>
                    <td>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          onClick={() => openDetail(a.id)}
                        >
                          Context
                        </button>
                        {canMutate ? (
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            onClick={() => openEdit(a)}
                          >
                            Edit
                          </button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {(creating || editing) ? (
        <div
          className="modal-backdrop"
          onClick={() => {
            setCreating(false);
            setEditing(null);
          }}
        >
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-label={creating ? 'Add asset' : 'Edit asset'}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h2>{creating ? 'Add Asset' : `Edit Asset: ${editing?.hostname}`}</h2>
              <button
                type="button"
                className="btn btn-ghost"
                aria-label="Close modal"
                onClick={() => {
                  setCreating(false);
                  setEditing(null);
                }}
              >
                ✕
              </button>
            </div>
            <form onSubmit={handleSaveAsset} className="modal-body stack-md">
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="ast-host">Hostname</label>
                  <input
                    id="ast-host"
                    required
                    value={hostname}
                    onChange={(e) => setHostname(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="ast-ips">IPs (comma-separated)</label>
                  <input
                    id="ast-ips"
                    value={ips}
                    onChange={(e) => setIps(e.target.value)}
                    placeholder="10.0.1.10"
                  />
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="ast-owner">Owner / Data Steward</label>
                  <input
                    id="ast-owner"
                    value={owner}
                    onChange={(e) => setOwner(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="ast-os">OS</label>
                  <input id="ast-os" value={osName} onChange={(e) => setOsName(e.target.value)} />
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="ast-type">Asset Type</label>
                  <select
                    id="ast-type"
                    value={assetType}
                    onChange={(e) => setAssetType(e.target.value)}
                  >
                    <option value="server">server</option>
                    <option value="workstation">workstation</option>
                    <option value="domain_controller">domain_controller</option>
                    <option value="network">network</option>
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="ast-env-edit">Environment</label>
                  <select
                    id="ast-env-edit"
                    value={environment}
                    onChange={(e) => setEnvironment(e.target.value)}
                  >
                    <option value="prod">prod</option>
                    <option value="staging">staging</option>
                    <option value="test">test</option>
                  </select>
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="ast-crit-edit">Criticality (1–5): {criticality}</label>
                  <input
                    id="ast-crit-edit"
                    type="range"
                    min={1}
                    max={5}
                    value={criticality}
                    onChange={(e) => setCriticality(Number(e.target.value))}
                  />
                </div>
                <div className="field">
                  <label htmlFor="ast-tags">Tags (comma-separated)</label>
                  <input
                    id="ast-tags"
                    value={tags}
                    onChange={(e) => setTags(e.target.value)}
                    placeholder="personal-data, dc"
                  />
                </div>
              </div>
              <div className="grid-2">
                <div className="field checkbox-field">
                  <label htmlFor="ast-pii">
                    <input
                      id="ast-pii"
                      type="checkbox"
                      checked={holdsPii}
                      onChange={(e) => setHoldsPii(e.target.checked)}
                    />{' '}
                    Holds Personal Data (DPDP Act)
                  </label>
                </div>
                <div className="field checkbox-field">
                  <label htmlFor="ast-known">
                    <input
                      id="ast-known"
                      type="checkbox"
                      checked={isKnown}
                      onChange={(e) => setIsKnown(e.target.checked)}
                    />{' '}
                    Known / Approved in Inventory
                  </label>
                </div>
              </div>
              <div className="row-actions">
                <button type="submit" className="btn btn-primary">
                  Save Asset
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {csvOpen ? (
        <div className="modal-backdrop" onClick={() => setCsvOpen(false)}>
          <div
            className="modal modal-wide"
            role="dialog"
            aria-modal="true"
            aria-label="Import assets CSV"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h2>Import Assets CSV</h2>
              <button
                type="button"
                className="btn btn-ghost"
                aria-label="Close modal"
                onClick={() => setCsvOpen(false)}
              >
                ✕
              </button>
            </div>
            <form onSubmit={handleImportCsv} className="modal-body stack-md">
              <textarea
                rows={8}
                className="mono"
                value={csvText}
                onChange={(e) => setCsvText(e.target.value)}
              />
              <div className="row-actions">
                <button type="submit" className="btn btn-primary">
                  Import Assets
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {detail ? (
        <div className="modal-backdrop" onClick={() => setDetail(null)}>
          <div
            className="modal modal-wide"
            role="dialog"
            aria-modal="true"
            aria-label="Asset context"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h2>Asset Context: {detail.hostname}</h2>
              <button
                type="button"
                className="btn btn-ghost"
                aria-label="Close modal"
                onClick={() => setDetail(null)}
              >
                ✕
              </button>
            </div>
            <div className="modal-body stack-md">
              <dl className="kv-grid">
                <dt>Log Sources</dt>
                <dd className="mono">{detail.log_sources.join(', ') || 'None observed'}</dd>
                <dt>Last Seen</dt>
                <dd>
                  <Timestamp value={detail.last_seen} />
                </dd>
                <dt>Recent Alerts</dt>
                <dd>{detail.alerts.length}</dd>
              </dl>
              {detail.alerts.length > 0 ? (
                <ul className="history-list">
                  {detail.alerts.map((al) => (
                    <li key={al.alert_id} className="history-item">
                      <div className="history-head">
                        <SeverityBadge severity={al.severity} />
                        <span className="mono">{al.rule_id}</span>
                        <span>{al.rule_title}</span>
                      </div>
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}

function ThreatIntelTab({
  canMutate,
  isAdmin,
  refreshTick,
}: {
  canMutate: boolean;
  isAdmin: boolean;
  refreshTick: number;
}) {
  const [iocs, setIocs] = useState<IOCRecord[]>([]);
  const [connectors, setConnectors] = useState<IntelConnectorRecord[]>([]);
  const [supportedProviders, setSupportedProviders] = useState<string[]>([
    'abuseipdb',
    'otx',
    'virustotal',
    'misp',
  ]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const [typeFilter, setTypeFilter] = useState('');
  const [activeOnly, setActiveOnly] = useState(true);
  const [lookupQ, setLookupQ] = useState('');

  const [addingIoc, setAddingIoc] = useState(false);
  const [iocType, setIocType] = useState('ip');
  const [iocVal, setIocVal] = useState('');
  const [iocSource, setIocSource] = useState('manual');
  const [iocConf, setIocConf] = useState(85);
  const [iocTags, setIocTags] = useState('');

  const [importing, setImporting] = useState(false);
  const [importFmt, setImportFmt] = useState<'csv' | 'stix'>('csv');
  const [importBody, setImportBody] = useState(SAMPLE_IOCS_CSV);

  const [editingConn, setEditingConn] = useState<string | null>(null);
  const [connEnabled, setConnEnabled] = useState(true);
  const [connApiKey, setConnApiKey] = useState('');
  const [connClearKey, setConnClearKey] = useState(false);
  const [connBaseUrl, setConnBaseUrl] = useState('');
  const [connRate, setConnRate] = useState(60);
  const [connTtl, setConnTtl] = useState(3600);

  const loadIntel = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const iocRes = await api.getIocs({
        indicator_type: typeFilter || undefined,
        active_only: activeOnly,
        q: lookupQ || undefined,
      });
      setIocs(iocRes.items);
      if (canMutate) {
        const connRes = await api.getIntelConnectors();
        setConnectors(connRes.items);
        if (connRes.supported_providers.length > 0) {
          setSupportedProviders(connRes.supported_providers);
        }
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load threat intel.');
    } finally {
      setLoading(false);
    }
  }, [typeFilter, activeOnly, lookupQ, canMutate]);

  useEffect(() => {
    loadIntel();
  }, [loadIntel, refreshTick]);

  async function handleAddIoc(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api.createIoc({
        indicator_type: iocType,
        indicator: iocVal.trim(),
        source: iocSource.trim() || 'manual',
        confidence: iocConf,
        tags: iocTags
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean),
        ttl_seconds: 86400,
      });
      setAddingIoc(false);
      setIocVal('');
      setMsg('IOC indicator added.');
      await loadIntel();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to add IOC.');
    }
  }

  async function handleImportIntel(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      let res;
      if (importFmt === 'stix') {
        const bundle = JSON.parse(importBody);
        res = await api.importIntel({ format: 'stix', bundle });
      } else {
        res = await api.importIntel({ format: 'csv', csv: importBody });
      }
      setImporting(false);
      setMsg(`Imported ${res.imported} IOC(s).`);
      await loadIntel();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'IOC import failed (check format).');
    }
  }

  function openConnectorConfig(provider: string) {
    const existing = connectors.find((c) => c.provider === provider);
    setEditingConn(provider);
    setConnEnabled(existing ? existing.enabled : true);
    setConnApiKey('');
    setConnClearKey(false);
    setConnBaseUrl(existing?.base_url ?? '');
    setConnRate(existing?.rate_limit_per_min ?? 60);
    setConnTtl(existing?.ttl_seconds ?? 3600);
  }

  async function handleSaveConnector(e: FormEvent) {
    e.preventDefault();
    if (!editingConn) return;
    setError(null);
    try {
      await api.updateIntelConnector(editingConn, {
        enabled: connEnabled,
        ...(connApiKey.trim() ? { api_key: connApiKey.trim() } : {}),
        clear_api_key: connClearKey,
        base_url: connBaseUrl.trim() || null,
        rate_limit_per_min: connRate,
        ttl_seconds: connTtl,
      });
      setEditingConn(null);
      setMsg(`Connector '${editingConn}' saved (API key stored encrypted).`);
      await loadIntel();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to save connector.');
    }
  }

  const maxLookupConf = iocs.length > 0 ? Math.max(...iocs.map((i) => i.confidence)) : 0;

  return (
    <div className="stack-lg">
      <section className="panel stack-md">
        <div className="panel-head" style={{ marginBottom: 0 }}>
          <div>
            <h2>Threat Intelligence IOCs ({iocs.length})</h2>
            {lookupQ.trim() ? (
              <span
                className={`status-pill ${iocs.length > 0 ? 'status-revoked' : 'status-online'}`}
              >
                {iocs.length > 0
                  ? `Match Found (max confidence ${maxLookupConf}%)`
                  : 'No Active IOC Match'}
              </span>
            ) : null}
          </div>
          {canMutate ? (
            <div className="row-actions">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setImporting(true)}
              >
                Import CSV / STIX
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => setAddingIoc(true)}
              >
                Add IOC
              </button>
            </div>
          ) : null}
        </div>

        <div className="filter-grid">
          <div className="field">
            <label htmlFor="ioc-q">Lookup / Filter Indicator</label>
            <input
              id="ioc-q"
              value={lookupQ}
              onChange={(e) => setLookupQ(e.target.value)}
              placeholder="IP, domain, hash, or source..."
            />
          </div>
          <div className="field">
            <label htmlFor="ioc-type">Indicator Type</label>
            <select id="ioc-type" value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
              <option value="">All Types</option>
              <option value="ip">IP</option>
              <option value="domain">Domain</option>
              <option value="hash">Hash</option>
            </select>
          </div>
          <div className="field checkbox-field">
            <label htmlFor="ioc-active">
              <input
                id="ioc-active"
                type="checkbox"
                checked={activeOnly}
                onChange={(e) => setActiveOnly(e.target.checked)}
              />{' '}
              Active (non-expired) only
            </label>
          </div>
        </div>
      </section>

      {error ? (
        <div className="form-error" role="alert">
          {error}
        </div>
      ) : null}
      {msg ? <div className="token-box">{msg}</div> : null}

      <section className="panel">
        {loading && iocs.length === 0 ? (
          <SkeletonRows rows={5} />
        ) : iocs.length === 0 ? (
          <EmptyState
            title="No threat intel indicators found"
            description="Add an IOC or import a CSV / STIX 2.1 bundle to enrich alerts on ingest."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Indicator</th>
                  <th>Type</th>
                  <th>Source</th>
                  <th>Confidence</th>
                  <th>Tags</th>
                  <th>Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {iocs.map((ioc) => (
                  <tr key={ioc.id}>
                    <td>
                      <EntityLink
                        type={normalizeEntityType(ioc.indicator_type)}
                        value={ioc.indicator}
                      />
                    </td>
                    <td className="mono">{ioc.indicator_type}</td>
                    <td className="mono">{ioc.source}</td>
                    <td>
                      <span
                        className={`status-pill ${
                          ioc.confidence >= 85
                            ? 'status-revoked'
                            : ioc.confidence >= 60
                              ? 'status-delayed'
                              : ''
                        }`}
                      >
                        {ioc.confidence}%
                      </span>
                    </td>
                    <td>{ioc.tags.join(', ') || '—'}</td>
                    <td>
                      <Timestamp value={ioc.last_seen} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {canMutate ? (
        <section className="panel stack-md">
          <h2>Feed Connectors (Fernet-Encrypted Keys)</h2>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Provider</th>
                  <th>Status</th>
                  <th>API Key</th>
                  <th>Rate Limit</th>
                  <th>TTL</th>
                  {isAdmin ? <th>Action</th> : null}
                </tr>
              </thead>
              <tbody>
                {supportedProviders.map((prov) => {
                  const cfg = connectors.find((c) => c.provider === prov);
                  return (
                    <tr key={prov}>
                      <td className="mono">{prov}</td>
                      <td>
                        <span
                          className={`status-pill ${cfg?.enabled ? 'status-online' : ''}`}
                        >
                          {cfg?.enabled ? 'Enabled' : 'Disabled'}
                        </span>
                      </td>
                      <td className="mono">
                        {cfg?.has_api_key ? 'Configured ([REDACTED])' : 'Not set'}
                      </td>
                      <td className="mono">{cfg?.rate_limit_per_min ?? 60}/min</td>
                      <td className="mono">{cfg?.ttl_seconds ?? 3600}s</td>
                      {isAdmin ? (
                        <td>
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            onClick={() => openConnectorConfig(prov)}
                          >
                            Configure
                          </button>
                        </td>
                      ) : null}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}

      {addingIoc ? (
        <div className="modal-backdrop" onClick={() => setAddingIoc(false)}>
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-label="Add IOC"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h2>Add Threat Intel IOC</h2>
              <button
                type="button"
                className="btn btn-ghost"
                aria-label="Close modal"
                onClick={() => setAddingIoc(false)}
              >
                ✕
              </button>
            </div>
            <form onSubmit={handleAddIoc} className="modal-body stack-md">
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="new-ioc-type">Type</label>
                  <select
                    id="new-ioc-type"
                    value={iocType}
                    onChange={(e) => setIocType(e.target.value)}
                  >
                    <option value="ip">ip</option>
                    <option value="domain">domain</option>
                    <option value="hash">hash</option>
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="new-ioc-conf">Confidence (0–100)</label>
                  <input
                    id="new-ioc-conf"
                    type="number"
                    min={0}
                    max={100}
                    value={iocConf}
                    onChange={(e) => setIocConf(Number(e.target.value))}
                  />
                </div>
              </div>
              <div className="field">
                <label htmlFor="new-ioc-val">Indicator</label>
                <input
                  id="new-ioc-val"
                  required
                  value={iocVal}
                  onChange={(e) => setIocVal(e.target.value)}
                  placeholder="203.0.113.99"
                />
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="new-ioc-src">Source</label>
                  <input
                    id="new-ioc-src"
                    value={iocSource}
                    onChange={(e) => setIocSource(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="new-ioc-tags">Tags (comma-separated)</label>
                  <input
                    id="new-ioc-tags"
                    value={iocTags}
                    onChange={(e) => setIocTags(e.target.value)}
                  />
                </div>
              </div>
              <div className="row-actions">
                <button type="submit" className="btn btn-primary">
                  Save IOC
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {importing ? (
        <div className="modal-backdrop" onClick={() => setImporting(false)}>
          <div
            className="modal modal-wide"
            role="dialog"
            aria-modal="true"
            aria-label="Import IOCs"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h2>Import Threat Intel (CSV / STIX 2.1)</h2>
              <button
                type="button"
                className="btn btn-ghost"
                aria-label="Close modal"
                onClick={() => setImporting(false)}
              >
                ✕
              </button>
            </div>
            <form onSubmit={handleImportIntel} className="modal-body stack-md">
              <div className="field">
                <label htmlFor="ioc-imp-fmt">Format</label>
                <select
                  id="ioc-imp-fmt"
                  value={importFmt}
                  onChange={(e) => setImportFmt(e.target.value as 'csv' | 'stix')}
                >
                  <option value="csv">CSV</option>
                  <option value="stix">STIX 2.1 JSON Bundle</option>
                </select>
              </div>
              <textarea
                rows={8}
                className="mono"
                value={importBody}
                onChange={(e) => setImportBody(e.target.value)}
              />
              <div className="row-actions">
                <button type="submit" className="btn btn-primary">
                  Import IOCs
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {editingConn ? (
        <div className="modal-backdrop" onClick={() => setEditingConn(null)}>
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-label={`Configure ${editingConn}`}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h2>Configure Connector: {editingConn}</h2>
              <button
                type="button"
                className="btn btn-ghost"
                aria-label="Close modal"
                onClick={() => setEditingConn(null)}
              >
                ✕
              </button>
            </div>
            <form onSubmit={handleSaveConnector} className="modal-body stack-md">
              <div className="field checkbox-field">
                <label htmlFor="conn-en">
                  <input
                    id="conn-en"
                    type="checkbox"
                    checked={connEnabled}
                    onChange={(e) => setConnEnabled(e.target.checked)}
                  />{' '}
                  Connector enabled
                </label>
              </div>
              <div className="field">
                <label htmlFor="conn-key">API Key (leave blank to keep existing)</label>
                <input
                  id="conn-key"
                  type="password"
                  value={connApiKey}
                  onChange={(e) => setConnApiKey(e.target.value)}
                  placeholder="Encrypted at rest via Fernet"
                />
              </div>
              <div className="field checkbox-field">
                <label htmlFor="conn-clear">
                  <input
                    id="conn-clear"
                    type="checkbox"
                    checked={connClearKey}
                    onChange={(e) => setConnClearKey(e.target.checked)}
                  />{' '}
                  Clear stored API key
                </label>
              </div>
              <div className="field">
                <label htmlFor="conn-url">Custom Base URL (required for MISP)</label>
                <input
                  id="conn-url"
                  value={connBaseUrl}
                  onChange={(e) => setConnBaseUrl(e.target.value)}
                  placeholder="https://misp.example.org"
                />
              </div>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="conn-rate">Rate limit / min</label>
                  <input
                    id="conn-rate"
                    type="number"
                    min={1}
                    value={connRate}
                    onChange={(e) => setConnRate(Number(e.target.value))}
                  />
                </div>
                <div className="field">
                  <label htmlFor="conn-ttl">Cache TTL (s)</label>
                  <input
                    id="conn-ttl"
                    type="number"
                    min={60}
                    value={connTtl}
                    onChange={(e) => setConnTtl(Number(e.target.value))}
                  />
                </div>
              </div>
              <div className="row-actions">
                <button type="submit" className="btn btn-primary">
                  Save Connector
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}
    </div>
  );
}

function ThreatMapTab({ refreshTick }: { refreshTick: number }) {
  const [data, setData] = useState<ThreatMapResponse | null>(null);
  const [windowKey, setWindowKey] = useState('24h');
  const [severity, setSeverity] = useState<Severity | ''>('');
  const [eventType, setEventType] = useState('');
  const [demoMode, setDemoMode] = useState(false);
  const [selectedLoc, setSelectedLoc] = useState<ThreatMapLocation | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadMap = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getThreatMap({
        window: windowKey,
        severity,
        event_type: eventType,
        demo: demoMode,
      });
      setData(res);
      setSelectedLoc(res.locations[0] ?? null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load threat map.');
    } finally {
      setLoading(false);
    }
  }, [windowKey, severity, eventType, demoMode]);

  useEffect(() => {
    loadMap();
  }, [loadMap, refreshTick]);

  const maxCount = data ? Math.max(1, ...data.locations.map((l) => l.count)) : 1;

  return (
    <div className="stack-lg">
      <section className="panel stack-md">
        <div className="panel-head" style={{ marginBottom: 0 }}>
          <div className="row-actions wrap">
            <h2>Aggregated Geo Attack Map</h2>
            {data?.demo ? <span className="flag-pill">DEMO MODE (Simulated Traffic)</span> : null}
          </div>
          <div className="field checkbox-field">
            <label htmlFor="map-demo-toggle">
              <input
                id="map-demo-toggle"
                type="checkbox"
                checked={demoMode}
                onChange={(e) => setDemoMode(e.target.checked)}
              />{' '}
              Demo Mode
            </label>
          </div>
        </div>

        <div className="filter-grid">
          <div className="field">
            <label htmlFor="map-win">Window</label>
            <select id="map-win" value={windowKey} onChange={(e) => setWindowKey(e.target.value)}>
              <option value="1h">1h</option>
              <option value="6h">6h</option>
              <option value="24h">24h</option>
              <option value="7d">7d</option>
              <option value="30d">30d</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="map-sev">Severity</label>
            <select
              id="map-sev"
              value={severity}
              onChange={(e) => setSeverity(e.target.value as Severity | '')}
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="map-cat">Event Category</label>
            <input
              id="map-cat"
              value={eventType}
              onChange={(e) => setEventType(e.target.value)}
              placeholder="authentication, process..."
            />
          </div>
        </div>
      </section>

      {loading && !data ? (
        <SkeletonRows rows={6} />
      ) : error ? (
        <ErrorState message={error} onRetry={loadMap} />
      ) : data ? (
        <>
          <div className="health-summary-row">
            <div className="health-stat">
              <span className="muted small-meta">Aggregated Events</span>
              <strong>{data.summary.total_events}</strong>
            </div>
            <div className="health-stat">
              <span className="muted small-meta">Unique Source IPs</span>
              <strong>{data.summary.unique_ips}</strong>
            </div>
            <div className="health-stat">
              <span className="muted small-meta">Countries / Regions</span>
              <strong>{data.summary.countries_count}</strong>
            </div>
            <div className="health-stat">
              <span className="muted small-meta">Selected Hotspot</span>
              <strong>
                {selectedLoc ? `${selectedLoc.city}, ${selectedLoc.country}` : 'None'}
              </strong>
            </div>
          </div>

          <div className="incidents-split-grid">
            <section className="panel stack-md">
              <h3>World GeoIP Activity (Click Marker)</h3>
              <div className="world-map-wrap">
                <svg
                  viewBox="0 0 800 380"
                  className="world-map-svg"
                  role="img"
                  aria-label="Aggregated world threat map"
                >
                  {/* Latitude / Longitude graticule */}
                  {[-60, -30, 0, 30, 60].map((lat) => {
                    const y = ((90 - lat) / 180) * 380;
                    return (
                      <line
                        key={`lat-${lat}`}
                        x1={0}
                        y1={y}
                        x2={800}
                        y2={y}
                        stroke="currentColor"
                        strokeOpacity={0.12}
                        strokeDasharray="3 3"
                      />
                    );
                  })}
                  {[-120, -60, 0, 60, 120].map((lon) => {
                    const x = ((lon + 180) / 360) * 800;
                    return (
                      <line
                        key={`lon-${lon}`}
                        x1={x}
                        y1={0}
                        x2={x}
                        y2={380}
                        stroke="currentColor"
                        strokeOpacity={0.12}
                        strokeDasharray="3 3"
                      />
                    );
                  })}
                  {/* Simplified continental silhouettes for spatial reference */}
                  <g fill="currentColor" fillOpacity={0.1} stroke="currentColor" strokeOpacity={0.22}>
                    <polygon points="80,65 210,55 235,120 175,165 110,145" />
                    <polygon points="180,185 245,195 265,280 215,345 185,295" />
                    <polygon points="370,60 445,55 460,115 385,125" />
                    <polygon points="380,135 465,135 485,255 425,315 375,235" />
                    <polygon points="455,60 690,55 720,165 595,195 510,165 465,125" />
                    <polygon points="645,235 725,245 735,310 660,315" />
                  </g>
                  {data.locations.map((loc) => {
                    const pt = projectLonLat(loc.lon, loc.lat);
                    const r = 6 + Math.round((loc.count / maxCount) * 16);
                    const color =
                      loc.critical > 0
                        ? 'var(--critical)'
                        : loc.high > 0
                          ? 'var(--high)'
                          : loc.is_internal
                            ? 'var(--online)'
                            : 'var(--chart-terracotta)';
                    const active =
                      selectedLoc?.country === loc.country && selectedLoc?.city === loc.city;
                    return (
                      <g
                        key={`${loc.country}:${loc.city}`}
                        className="map-marker"
                        onClick={() => setSelectedLoc(loc)}
                      >
                        <circle
                          cx={pt.x}
                          cy={pt.y}
                          r={r + 4}
                          fill={color}
                          fillOpacity={active ? 0.35 : 0.16}
                        />
                        <circle
                          cx={pt.x}
                          cy={pt.y}
                          r={r}
                          fill={color}
                          fillOpacity={0.82}
                          stroke={active ? 'var(--text)' : 'none'}
                          strokeWidth={2}
                        />
                        <text x={pt.x + r + 4} y={pt.y + 4} fontSize="11" fill="currentColor">
                          {loc.country} ({loc.count})
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>

              {data.locations.length === 0 ? (
                <EmptyState
                  title="No geo-located source IPs in this window"
                  description="Toggle Demo Mode above to preview simulated global traffic, or widen the time window."
                />
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Location</th>
                        <th>Events</th>
                        <th>Crit / High / Med / Low</th>
                        <th>Unique IPs</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.locations.map((loc) => (
                        <tr
                          key={`${loc.country}-${loc.city}`}
                          className="clickable-row"
                          onClick={() => setSelectedLoc(loc)}
                        >
                          <td>
                            <div className="cell-title">
                              {loc.city}, {loc.country_name}
                            </div>
                            {loc.is_internal ? <span className="tag-pill">Internal/Local</span> : null}
                          </td>
                          <td className="mono">{loc.count}</td>
                          <td className="mono">
                            {loc.critical} / {loc.high} / {loc.medium} / {loc.low}
                          </td>
                          <td className="mono">{loc.unique_ips}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section className="panel stack-md">
              <h3>Live High-Severity Feed ({data.live_feed.length})</h3>
              {data.live_feed.length === 0 ? (
                <p className="muted small-meta">No critical/high events in the selected window.</p>
              ) : (
                <div className="stack-xs">
                  {data.live_feed.map((item) => (
                    <div key={item.event_id} className="event-card">
                      <div className="event-card-head">
                        <SeverityBadge severity={item.severity as Severity} />
                        <EntityLink type="ip" value={item.src_ip} />
                        <span className="tag-pill">
                          {item.city}, {item.country}
                        </span>
                      </div>
                      <div>{item.message}</div>
                      <div className="muted small-meta">
                        <Timestamp value={item.event_time} /> · {item.category}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>
        </>
      ) : null}
    </div>
  );
}
