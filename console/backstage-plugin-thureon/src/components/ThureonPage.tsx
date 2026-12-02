import { useEffect, useState } from 'react';
import { Content, Header, InfoCard, Page, Progress, Table, TableColumn, WarningPanel } from '@backstage/core-components';
import { useApi } from '@backstage/core-plugin-api';
import { AIAsset, PolicyReportResult, RedTeamCampaign, thureonApiRef } from '../api';

type Finding = PolicyReportResult & { namespace: string };

const assetColumns: TableColumn<AIAsset>[] = [
  { title: 'Kind', field: 'spec.kind' },
  { title: 'Name', field: 'spec.name' },
  { title: 'Namespace', field: 'metadata.namespace' },
  { title: 'Exposure', render: a => a.spec.properties?.exposure ?? '' },
  { title: 'Engine', render: a => a.spec.properties?.engine ?? '' },
  { title: 'Source', field: 'spec.source' },
];

const findingColumns: TableColumn<Finding>[] = [
  { title: 'Severity', field: 'severity' },
  { title: 'Detection', field: 'policy' },
  { title: 'Namespace', field: 'namespace' },
  { title: 'Resource', render: f => f.resources?.map(r => `${r.kind}/${r.name}`).join(', ') ?? '' },
  { title: 'Message', field: 'message' },
  { title: 'Remediation', render: f => f.properties?.remediation ?? '' },
];

const campaignColumns: TableColumn<RedTeamCampaign>[] = [
  { title: 'Campaign', field: 'metadata.name' },
  { title: 'Target', field: 'spec.target' },
  { title: 'Schedule', field: 'spec.schedule' },
  { title: 'Risk', render: c => (c.status?.riskScore ?? '–').toString() },
  { title: 'Baseline', render: c => (c.spec.baseline ?? '–').toString() },
  { title: 'Gate', render: c => (c.status?.passed === undefined ? '–' : c.status.passed ? 'pass' : 'FAIL') },
];

const severityRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export const ThureonPage = ({ cluster = 'default' }: { cluster?: string }) => {
  const api = useApi(thureonApiRef);
  const [state, setState] = useState<{ assets: AIAsset[]; findings: Finding[]; campaigns: RedTeamCampaign[] }>();
  const [error, setError] = useState<Error>();

  useEffect(() => {
    Promise.all([api.listAssets(cluster), api.listPostureReports(cluster), api.listCampaigns(cluster)])
      .then(([assets, reports, campaigns]) => {
        const findings = reports.flatMap(r =>
          (r.results ?? []).map(res => ({ ...res, namespace: r.metadata.namespace ?? 'cluster' })),
        );
        findings.sort((a, b) => (severityRank[a.severity ?? 'info'] ?? 9) - (severityRank[b.severity ?? 'info'] ?? 9));
        setState({ assets, findings, campaigns });
      })
      .catch(setError);
  }, [api, cluster]);

  return (
    <Page themeId="tool">
      <Header title="Thureon" subtitle="AI security: inventory, posture and red teaming" />
      <Content>
        {error && <WarningPanel title="Could not load Thureon data" message={error.message} />}
        {!state && !error && <Progress />}
        {state && (
          <>
            <InfoCard title="Summary">
              {state.assets.length} AI assets · {state.findings.length} posture findings ·{' '}
              {state.campaigns.filter(c => c.status?.passed === false).length} failing red-team gates
            </InfoCard>
            <Table title="Posture findings" options={{ paging: true, pageSize: 10 }} columns={findingColumns} data={state.findings} />
            <Table title="AI inventory" options={{ paging: true, pageSize: 10 }} columns={assetColumns} data={state.assets} />
            <Table title="Red-team campaigns" options={{ paging: false }} columns={campaignColumns} data={state.campaigns} />
          </>
        )}
      </Content>
    </Page>
  );
};
