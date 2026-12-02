import { createApiRef, DiscoveryApi, FetchApi } from '@backstage/core-plugin-api';

/** Thureon resources are Kubernetes CRDs; the plugin reads them through the
 * Backstage Kubernetes proxy (`/api/kubernetes/proxy`), so no extra backend
 * or credentials are needed beyond the Kubernetes plugin's cluster config. */
export interface AIAsset {
  metadata: { name: string; namespace: string };
  spec: { kind: string; name: string; location: string; source?: string; properties?: Record<string, string> };
}

export interface PolicyReportResult {
  policy: string; rule?: string; severity?: string; result: string; message?: string;
  resources?: { kind: string; name: string; namespace?: string }[];
  properties?: Record<string, string>;
}

export interface PolicyReport {
  metadata: { name: string; namespace?: string };
  summary?: { fail?: number; pass?: number };
  results?: PolicyReportResult[];
}

export interface RedTeamCampaign {
  metadata: { name: string; namespace: string };
  spec: { target: string; schedule?: string; suites?: string[]; baseline?: number };
  status?: { riskScore?: number; passed?: boolean; attempted?: number; succeeded?: number; lastRun?: string };
}

export interface ThureonApi {
  listAssets(cluster: string): Promise<AIAsset[]>;
  listPostureReports(cluster: string): Promise<PolicyReport[]>;
  listCampaigns(cluster: string): Promise<RedTeamCampaign[]>;
}

export const thureonApiRef = createApiRef<ThureonApi>({ id: 'plugin.thureon.api' });

export class ThureonClient implements ThureonApi {
  constructor(private readonly opts: { discoveryApi: DiscoveryApi; fetchApi: FetchApi }) {}

  private async list<T>(cluster: string, path: string): Promise<T[]> {
    const base = await this.opts.discoveryApi.getBaseUrl('kubernetes');
    const res = await this.opts.fetchApi.fetch(`${base}/proxy${path}`, {
      headers: { 'Backstage-Kubernetes-Cluster': cluster },
    });
    if (!res.ok) {
      throw new Error(`Thureon: ${path} returned HTTP ${res.status}`);
    }
    const body = (await res.json()) as { items?: T[] };
    return body.items ?? [];
  }

  listAssets(cluster: string) {
    return this.list<AIAsset>(cluster, '/apis/thureon.dev/v1alpha1/aiassets');
  }

  async listPostureReports(cluster: string) {
    const reports = await this.list<PolicyReport>(cluster, '/apis/wgpolicyk8s.io/v1alpha2/policyreports');
    return reports.filter(r => r.metadata.name === 'thureon-ai-posture');
  }

  listCampaigns(cluster: string) {
    return this.list<RedTeamCampaign>(cluster, '/apis/thureon.dev/v1alpha1/redteamcampaigns');
  }
}
