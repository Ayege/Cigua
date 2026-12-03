import { createApiRef, DiscoveryApi, FetchApi } from '@backstage/core-plugin-api';

/** Cigua resources are Kubernetes CRDs; the plugin reads them through the
 * Backstage Kubernetes proxy (`/api/kubernetes/proxy`). Coverage comes from
 * the Cigua console's read-only JSON API and findings from the findings store,
 * both through the Backstage proxy (`/api/proxy/cigua-console`,
 * `/api/proxy/cigua-store`), which adds the bearer token server side. */

export interface Meta {
  name: string;
  namespace?: string;
  creationTimestamp?: string;
}

export interface AIApproval {
  approvedBy: string;
  approvedAt?: string;
  expires?: string;
}

export interface AIRegister {
  owner?: string;
  purpose?: string;
  riskTier?: string;
  dataCategories?: string[];
  approval?: AIApproval;
  controls?: string[];
}

export interface AIAsset {
  metadata: Meta;
  spec: {
    kind: string; name: string; location: string; source?: string;
    properties?: Record<string, string>; register?: AIRegister;
  };
}

export interface PolicyReportResult {
  policy: string; rule?: string; severity?: string; result: string; message?: string;
  resources?: { kind: string; name: string; namespace?: string }[];
  properties?: Record<string, string>;
}

export interface PolicyReport {
  metadata: Meta;
  summary?: { fail?: number; pass?: number };
  results?: PolicyReportResult[];
}

export interface RedTeamCampaign {
  metadata: Meta;
  spec: { target: string; schedule?: string; suites?: string[]; baseline?: number };
  status?: { riskScore?: number; passed?: boolean; attempted?: number; succeeded?: number; lastRun?: string };
}

export interface ToolRule {
  server?: string;
  tool?: string;
}

export interface AgentPolicy {
  metadata: Meta;
  spec: {
    agents: string[]; allow?: ToolRule[]; requireApproval?: ToolRule[]; deny?: ToolRule[];
    defaultAction?: string; allowedPeers?: string[];
  };
}

export interface AgentQuarantine {
  metadata: Meta;
  spec: { agent: string; reason: string; until?: string };
}

export interface AgentGrant {
  metadata: Meta;
  spec: {
    agent: string; tools: ToolRule[]; maxCalls?: number; session?: string;
    grantedBy: string; expiresAt: string;
  };
}

export interface ToolApproval {
  metadata: Meta;
  spec: {
    callHash: string; agent: string; server?: string; tool: string; arguments?: string;
    status: string; reason?: string; approver?: string; created: string; decided?: string; expiresAt: string;
  };
}

/** Coverage statuses (ADR-0018). An id is never covered without evidence. */
export type CoverageStatus = 'meets target' | 'below target' | 'not measured' | 'deterministic';

export interface CoverageRow {
  id: string; title: string; category: string; severity: string; status: CoverageStatus;
  detector?: string; suite?: string; f1?: number; recall?: number; fpr?: number;
  /** Directions the id inspects; absent means every direction. */
  directions?: string[];
}

export interface Coverage {
  targets: { f1: number; fpr: number };
  counts: Partial<Record<CoverageStatus, number>>;
  rows: CoverageRow[];
}

/** A findings search result: the store's CSV export (first column is time). */
export interface FindingsTable {
  header: string[];
  rows: string[][];
}

/** An alert rule on the findings store and when it last fired (ADR-0030). */
export interface AlertRule {
  name: string;
  view: string;
  query?: string;
  threshold: number;
  window: string; // Go duration, e.g. 10m0s
  cooldown?: string;
  severity?: string;
  channels?: string[];
  last_fired?: string;
}

/** A suppression hides matching records from alerts until it expires. */
export interface Suppression {
  id: string;
  collection: string;
  query: string;
  reason: string;
  by: string;
  created: string;
  expires: string;
  active: boolean;
}

/** A GatewayPolicy rated by the console: per-route coverage and risks. */
export interface RouteRating {
  name: string; namespace?: string; target: string; profile: string; profileMissing: boolean;
  protocols?: string[]; failureMode?: string; counts: Record<string, number>; risks?: string[]; pluginsChecked: boolean;
  /** Runtime ids left out: none of their directions is carried by the route's protocols. */
  outOfScope: number;
}

export interface SupplyChain {
  policies: { name: string; namespace?: string; images?: string[]; requireSignature: boolean; attestations?: string[]; mode?: string }[];
  trust: { name: string; digest: string; state: string; reason?: string; actor?: string; time?: string }[];
  trustConfigured: boolean; trustError?: string;
  artifacts: { kind: string; name: string; namespace?: string; location: string; digest?: string }[];
  unsigned: number; revoked: number;
  malicious: { name: string; namespace?: string; location: string; ecosystem?: string; package?: string; version?: string; advisories?: string }[];
  intelConfigured: boolean; intelSynced?: string;
  checks: { policy: string; rule?: string; result: string; severity?: string; resource?: string; message?: string; remediation?: string }[];
}

export interface ThreatIntel {
  configured: boolean; error?: string; updated?: string; total?: number; maliciousTotal?: number;
  affected?: { name: string; namespace?: string; package?: string; version?: string; advisories?: string; malicious?: string; severity?: string; fixedIn?: string }[];
  advisories?: { id: string; aliases?: string[]; summary?: string; severity: string; malicious: boolean; packages: string[]; modified?: string }[];
}

export interface ToolCallRow { name: string; total: number; blocked: number; approval: number }

export interface ToolCalls {
  configured: boolean; error?: string; since: string; total: number; blocked: number; untrusted: number; offPlan: number;
  tools: ToolCallRow[]; servers: ToolCallRow[]; agents: ToolCallRow[];
  classes: { value: string; count: number }[]; controls: { value: string; count: number }[];
}

export interface PluginRow {
  name: string; namespace?: string; kind: string; runs?: string; ready: boolean; verified: boolean; pinned: boolean;
  detectionIds?: string[]; meetTarget: number;
}

export interface Scorecard {
  detector: string; version?: string; suite: string; suiteVersion?: string; created: string; samples: number; errors: number;
  ids: number; meetTarget: number; latest: boolean; p50: string; p95: string; normalized: boolean;
}

export interface Probe { id: string; detection: string; category: string; source: string; suites?: string[]; tags?: string[]; turns: number }

export interface FindingsQuery {
  q?: string;
  view?: string;
}

/** ProxyNotConfiguredError means the Backstage proxy entry is missing or
 * its target is unreachable (404, 502, 503 or a network error). */
export class ProxyNotConfiguredError extends Error {
  constructor(readonly entry: string, detail: string) {
    super(`The Backstage proxy entry /${entry} is not configured or unreachable (${detail})`);
    this.name = 'ProxyNotConfiguredError';
  }
}

export interface CiguaApi {
  listAssets(cluster: string): Promise<AIAsset[]>;
  listPostureReports(cluster: string): Promise<PolicyReport[]>;
  listCampaigns(cluster: string): Promise<RedTeamCampaign[]>;
  listApprovals(cluster: string): Promise<ToolApproval[]>;
  listAgentPolicies(cluster: string): Promise<AgentPolicy[]>;
  listQuarantines(cluster: string): Promise<AgentQuarantine[]>;
  listGrants(cluster: string): Promise<AgentGrant[]>;
  getCoverage(): Promise<Coverage>;
  searchFindings(query: FindingsQuery): Promise<FindingsTable>;
  listAlertRules(): Promise<AlertRule[]>;
  listSuppressions(): Promise<Suppression[]>;
  listRoutes(): Promise<RouteRating[]>;
  getSupplyChain(): Promise<SupplyChain>;
  getThreatIntel(): Promise<ThreatIntel>;
  getToolCalls(since: string): Promise<ToolCalls>;
  listPlugins(): Promise<PluginRow[]>;
  listScorecards(): Promise<Scorecard[]>;
  listProbes(): Promise<Probe[]>;
}

export const ciguaApiRef = createApiRef<CiguaApi>({ id: 'plugin.cigua.api' });

/** Columns asked of the findings store (time is always added first). */
export const findingColumns = ['severity', 'detection', 'action', 'agent', 'route', 'tool', 'source'];

/** parseCSV parses RFC 4180 CSV: quoted fields, doubled quotes, CRLF or LF. */
export function parseCSV(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          quoted = false;
        }
      } else {
        field += c;
      }
      continue;
    }
    if (c === '"') {
      quoted = true;
    } else if (c === ',') {
      row.push(field);
      field = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += c;
    }
  }
  if (field !== '' || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

/** displayValue removes the quote the server prefixes to values starting
 * with a formula character (CSV injection guard); for display only. */
export function displayValue(v: string): string {
  return v.length > 1 && v[0] === "'" && '=+-@'.includes(v[1]) ? v.slice(1) : v;
}

export class CiguaClient implements CiguaApi {
  constructor(private readonly opts: { discoveryApi: DiscoveryApi; fetchApi: FetchApi }) {}

  private async list<T>(cluster: string, path: string): Promise<T[]> {
    const base = await this.opts.discoveryApi.getBaseUrl('kubernetes');
    const res = await this.opts.fetchApi.fetch(`${base}/proxy${path}`, {
      headers: { 'Backstage-Kubernetes-Cluster': cluster },
    });
    if (!res.ok) {
      throw new Error(`Cigua: ${path} returned HTTP ${res.status}`);
    }
    const body = (await res.json()) as { items?: T[] };
    return body.items ?? [];
  }

  private async proxied(entry: string, path: string): Promise<Response> {
    const base = await this.opts.discoveryApi.getBaseUrl('proxy');
    let res: Response;
    try {
      res = await this.opts.fetchApi.fetch(`${base}/${entry}${path}`);
    } catch (e) {
      throw new ProxyNotConfiguredError(entry, e instanceof Error ? e.message : String(e));
    }
    if ([404, 502, 503].includes(res.status)) {
      throw new ProxyNotConfiguredError(entry, `HTTP ${res.status}`);
    }
    if (!res.ok) {
      let detail = '';
      try {
        detail = ((await res.json()) as { error?: string }).error ?? '';
      } catch {
        // not JSON
      }
      throw new Error(`Cigua: /${entry}${path.split('?')[0]} returned HTTP ${res.status}${detail ? `: ${detail}` : ''}`);
    }
    return res;
  }

  listAssets(cluster: string) {
    return this.list<AIAsset>(cluster, '/apis/cigua.dev/v1alpha1/aiassets');
  }

  async listPostureReports(cluster: string) {
    const reports = await this.list<PolicyReport>(cluster, '/apis/wgpolicyk8s.io/v1alpha2/policyreports');
    return reports.filter(r => r.metadata.name === 'cigua-ai-posture');
  }

  listCampaigns(cluster: string) {
    return this.list<RedTeamCampaign>(cluster, '/apis/cigua.dev/v1alpha1/redteamcampaigns');
  }

  listApprovals(cluster: string) {
    return this.list<ToolApproval>(cluster, '/apis/cigua.dev/v1alpha1/toolapprovals');
  }

  listAgentPolicies(cluster: string) {
    return this.list<AgentPolicy>(cluster, '/apis/cigua.dev/v1alpha1/agentpolicies');
  }

  listQuarantines(cluster: string) {
    return this.list<AgentQuarantine>(cluster, '/apis/cigua.dev/v1alpha1/agentquarantines');
  }

  listGrants(cluster: string) {
    return this.list<AgentGrant>(cluster, '/apis/cigua.dev/v1alpha1/agentgrants');
  }

  async getCoverage() {
    const res = await this.proxied('cigua-console', '/api/v1/coverage');
    return (await res.json()) as Coverage;
  }

  /** console reads one of the console's read-only JSON endpoints. */
  private async console<T>(path: string): Promise<T> {
    const res = await this.proxied('cigua-console', `/api/v1/${path}`);
    return (await res.json()) as T;
  }

  async listRoutes() {
    return (await this.console<{ routes?: RouteRating[] }>('routes')).routes ?? [];
  }

  getSupplyChain() {
    return this.console<SupplyChain>('supply-chain');
  }

  getThreatIntel() {
    return this.console<ThreatIntel>('intel');
  }

  getToolCalls(since: string) {
    return this.console<ToolCalls>(`tool-calls?${new URLSearchParams({ since }).toString()}`);
  }

  async listPlugins() {
    return (await this.console<{ plugins?: PluginRow[] }>('plugins')).plugins ?? [];
  }

  async listScorecards() {
    return (await this.console<{ scorecards?: Scorecard[] }>('benchmarks')).scorecards ?? [];
  }

  async listProbes() {
    return (await this.console<{ probes?: Probe[] }>('library')).probes ?? [];
  }

  async listAlertRules() {
    const res = await this.proxied('cigua-store', '/v1/alerts');
    return ((await res.json()) as { rules?: AlertRule[] }).rules ?? [];
  }

  async listSuppressions() {
    const res = await this.proxied('cigua-store', '/v1/suppressions');
    return ((await res.json()) as { suppressions?: Suppression[] }).suppressions ?? [];
  }

  async searchFindings(query: FindingsQuery) {
    const p = new URLSearchParams({ collection: 'findings', format: 'csv', columns: findingColumns.join(','), limit: '200' });
    if (query.view) {
      p.set('view', query.view);
    } else {
      p.set('q', query.q ?? '');
    }
    const res = await this.proxied('cigua-store', `/v1/export?${p.toString()}`);
    const [header = [], ...rows] = parseCSV(await res.text());
    return { header, rows: rows.filter(r => r.length > 1 || r[0] !== '') };
  }
}
