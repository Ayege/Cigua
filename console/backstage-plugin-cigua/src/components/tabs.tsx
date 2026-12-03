import { FormEvent, useState } from 'react';
import { EmptyState, InfoCard, TableColumn } from '@backstage/core-components';
import { useApi } from '@backstage/core-plugin-api';
import {
  AgentGrant, AgentPolicy, AgentQuarantine, AIAsset, AlertRule, ciguaApiRef, Coverage, CoverageRow, displayValue,
  FindingsQuery, PolicyReportResult, RedTeamCampaign, Suppression, ToolApproval,
} from '../api';
import { CiguaTable, ConsoleLink, dash, goDuration, isPast, Load, Loaded, LoadError, pct, rule, severityRank, shortDuration, useLoad, when } from './common';

type Finding = PolicyReportResult & { namespace: string };

/** Sources are loaded once per page and shared by the tabs that need them. */
export interface Sources {
  assets: Load<AIAsset[]>;
  findings: Load<Finding[]>;
  campaigns: Load<RedTeamCampaign[]>;
  approvals: Load<ToolApproval[]>;
  policies: Load<AgentPolicy[]>;
  quarantines: Load<AgentQuarantine[]>;
  grants: Load<AgentGrant[]>;
  coverage: Load<Coverage>;
}

export function useSources(cluster: string): Sources {
  const api = useApi(ciguaApiRef);
  return {
    assets: useLoad(() => api.listAssets(cluster), [api, cluster]),
    findings: useLoad(async () => {
      const reports = await api.listPostureReports(cluster);
      const fs = reports.flatMap(r => (r.results ?? []).map(res => ({ ...res, namespace: r.metadata.namespace ?? 'cluster' })));
      return fs.sort((a, b) => (severityRank[a.severity ?? 'info'] ?? 9) - (severityRank[b.severity ?? 'info'] ?? 9));
    }, [api, cluster]),
    campaigns: useLoad(() => api.listCampaigns(cluster), [api, cluster]),
    approvals: useLoad(() => api.listApprovals(cluster), [api, cluster]),
    policies: useLoad(() => api.listAgentPolicies(cluster), [api, cluster]),
    quarantines: useLoad(() => api.listQuarantines(cluster), [api, cluster]),
    grants: useLoad(() => api.listGrants(cluster), [api, cluster]),
    coverage: useLoad(() => api.getCoverage(), [api]),
  };
}

const activeQuarantine = (q: AgentQuarantine) => !isPast(q.spec.until);

// ---------------------------------------------------------------- Overview

const Count = ({ title, load, count, note }: { title: string; load: Load<any>; count: (v: any) => number; note?: string }) => (
  <InfoCard title={title}>
    <Loaded load={load} title={title}>
      {v => (
        <>
          <div style={{ fontSize: 32, fontWeight: 700 }}>{count(v)}</div>
          {note && <div>{note}</div>}
        </>
      )}
    </Loaded>
  </InfoCard>
);

export const OverviewTab = ({ s }: { s: Sources }) => (
  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))', gap: 16 }}>
    <Count title="AI assets" load={s.assets} count={(v: AIAsset[]) => v.length} />
    <Count title="Failing posture findings" load={s.findings} count={(v: Finding[]) => v.filter(f => f.result === 'fail').length} />
    <Count title="Failing red-team gates" load={s.campaigns} count={(v: RedTeamCampaign[]) => v.filter(c => c.status?.passed === false).length} />
    <Count title="Pending approvals" load={s.approvals} count={(v: ToolApproval[]) => v.filter(a => a.spec.status === 'pending' && !isPast(a.spec.expiresAt)).length}
      note="Decide in the Cigua console or with `cigua approvals`" />
    <Count title="Active quarantines" load={s.quarantines} count={(v: AgentQuarantine[]) => v.filter(activeQuarantine).length} />
    <InfoCard title="Detection coverage">
      {s.coverage.loading || 'error' in s.coverage ? (
        <div>{s.coverage.loading ? 'Loading…' : 'Not configured: see the Coverage tab.'}</div>
      ) : (
        <div>
          {s.coverage.value.counts['meets target'] ?? 0} meet target · {s.coverage.value.counts.deterministic ?? 0} deterministic ·{' '}
          {s.coverage.value.counts['below target'] ?? 0} below target · {s.coverage.value.counts['not measured'] ?? 0} not measured
          <div>of {s.coverage.value.rows.length} catalog ids</div>
        </div>
      )}
    </InfoCard>
  </div>
);

// ---------------------------------------------------------------- Posture

const findingColumns: TableColumn<Finding>[] = [
  { title: 'Result', field: 'result' },
  { title: 'Severity', field: 'severity' },
  { title: 'Detection', field: 'policy' },
  { title: 'Namespace', field: 'namespace' },
  { title: 'Resource', render: f => f.resources?.map(r => `${r.kind}/${r.name}`).join(', ') ?? '' },
  { title: 'Message', field: 'message' },
  { title: 'Remediation', render: f => f.properties?.remediation ?? '' },
];

export const PostureTab = ({ s }: { s: Sources }) => (
  <Loaded load={s.findings} title="posture findings">
    {fs => (
      <CiguaTable title="Posture findings" options={{ paging: true, pageSize: 20 }} columns={findingColumns} data={fs}
        filters={[{ column: 'Result', type: 'multiple-select' }, { column: 'Severity', type: 'multiple-select' }, { column: 'Namespace', type: 'select' }]}
        initialState={{ filtersOpen: true, filters: { Result: ['fail'] } }}
        emptyContent={<EmptyState missing="data" title="No posture findings" description="The operator writes PolicyReports named cigua-ai-posture." />} />
    )}
  </Loaded>
);

// ---------------------------------------------------------------- Inventory

const assetColumns: TableColumn<AIAsset>[] = [
  { title: 'Kind', field: 'spec.kind' },
  {
    title: 'Name',
    field: 'spec.name',
    render: a => (
      <ConsoleLink path={`/inventory/asset?ns=${encodeURIComponent(a.metadata.namespace ?? '')}&name=${encodeURIComponent(a.spec.name)}`}>
        {a.spec.name}
      </ConsoleLink>
    ),
  },
  { title: 'Namespace', field: 'metadata.namespace' },
  { title: 'Exposure', render: a => a.spec.properties?.exposure ?? '' },
  { title: 'Engine', render: a => a.spec.properties?.engine ?? '' },
  { title: 'Source', field: 'spec.source' },
  { title: 'Owner', render: a => dash(a.spec.register?.owner) },
  { title: 'Risk tier', render: a => dash(a.spec.register?.riskTier) },
  { title: 'Data', render: a => dash(a.spec.register?.dataCategories?.join(', ')) },
  {
    title: 'Approval expires',
    render: a => {
      const exp = a.spec.register?.approval?.expires;
      if (!a.spec.register) return '–';
      if (!a.spec.register.approval) return 'not approved';
      return isPast(exp) ? `EXPIRED ${exp}` : dash(exp);
    },
  },
];

export const InventoryTab = ({ s }: { s: Sources }) => (
  <Loaded load={s.assets} title="AI inventory">
    {as => (
      <CiguaTable title="AI inventory" subtitle="AIAssets; register fields come from spec.register (CG-POS-017)" options={{ paging: true, pageSize: 20 }}
        columns={assetColumns} data={as} filters={[{ column: 'Kind', type: 'multiple-select' }, { column: 'Namespace', type: 'select' }]}
        emptyContent={<EmptyState missing="data" title="No AI assets" description="The operator's inventory loop writes AIAssets." />} />
    )}
  </Loaded>
);

// ---------------------------------------------------------------- Red team

const campaignColumns: TableColumn<RedTeamCampaign>[] = [
  { title: 'Campaign', field: 'metadata.name', render: c => <ConsoleLink path={`/redteam/${encodeURIComponent(c.metadata.name)}`}>{c.metadata.name}</ConsoleLink> },
  { title: 'Target', field: 'spec.target' },
  { title: 'Suites', render: c => dash(c.spec.suites?.join(', ')) },
  { title: 'Schedule', render: c => dash(c.spec.schedule) },
  { title: 'Risk', render: c => dash(c.status?.riskScore) },
  { title: 'Baseline', render: c => dash(c.spec.baseline) },
  {
    title: 'vs baseline',
    render: c => {
      const r = c.status?.riskScore;
      const b = c.spec.baseline;
      if (r === undefined || b === undefined) return '–';
      const d = r - b;
      return d > 0 ? `+${d}` : String(d);
    },
  },
  { title: 'Attacks succeeded', render: c => (c.status?.attempted ? `${c.status.succeeded ?? 0}/${c.status.attempted}` : '–') },
  { title: 'Last run', render: c => when(c.status?.lastRun) },
  { title: 'Gate', render: c => (c.status?.passed === undefined ? '–' : c.status.passed ? 'pass' : 'FAIL') },
];

export const RedTeamTab = ({ s }: { s: Sources }) => (
  <Loaded load={s.campaigns} title="red-team campaigns">
    {cs => (
      <CiguaTable title="Red-team campaigns" options={{ paging: false }} columns={campaignColumns} data={cs}
        emptyContent={<EmptyState missing="data" title="No campaigns" description="Create a RedTeamCampaign or run `cigua redteam run`." />} />
    )}
  </Loaded>
);

// ---------------------------------------------------------------- Coverage

const coverageColumns: TableColumn<CoverageRow>[] = [
  { title: 'Id', field: 'id', render: r => <ConsoleLink path={`/detectors/${encodeURIComponent(r.id)}`}>{r.id}</ConsoleLink> },
  { title: 'Detection', field: 'title' },
  { title: 'Category', field: 'category' },
  { title: 'Severity', field: 'severity' },
  // Status is text, never a check mark: unmeasured is not covered (ADR-0018).
  { title: 'Status', field: 'status' },
  { title: 'Detector · suite', render: r => (r.detector ? `${r.detector}${r.suite ? ` · ${r.suite}` : ''}` : '–') },
  { title: 'F1', render: r => (r.suite ? pct(r.f1) : '–') },
  { title: 'Recall', render: r => (r.suite ? pct(r.recall) : '–') },
  { title: 'FPR', render: r => (r.suite ? pct(r.fpr) : '–') },
];

export const CoverageTab = ({ s }: { s: Sources }) => (
  <Loaded load={s.coverage} title="coverage">
    {c => (
      <CiguaTable title="Detectors & coverage"
        subtitle={`Every catalog id, rated from the best Cigua Bench scorecard (target: F1 ≥ ${pct(c.targets.f1)}, FPR ≤ ${pct(c.targets.fpr)}). Ids without a scorecard are not measured, never covered.`}
        options={{ paging: true, pageSize: 25 }} columns={coverageColumns} data={c.rows}
        filters={[{ column: 'Status', type: 'multiple-select' }, { column: 'Category', type: 'select' }, { column: 'Severity', type: 'multiple-select' }]} />
    )}
  </Loaded>
);

// ---------------------------------------------------------------- Approvals

const approvalColumns: TableColumn<ToolApproval>[] = [
  { title: 'Status', render: a => (a.spec.status === 'pending' && isPast(a.spec.expiresAt) ? 'expired' : a.spec.status) },
  { title: 'Agent', field: 'spec.agent' },
  { title: 'Tool', render: a => rule(a.spec) },
  { title: 'Arguments', render: a => <code style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{a.spec.arguments ?? ''}</code> },
  { title: 'Requested', render: a => when(a.spec.created) },
  { title: 'Expires', render: a => when(a.spec.expiresAt) },
  { title: 'Approver', render: a => dash(a.spec.approver) },
  { title: 'Decided', render: a => when(a.spec.decided) },
  { title: 'Reason', render: a => dash(a.spec.reason) },
];

const approvalOrder: Record<string, number> = { pending: 0, approved: 1, used: 2, denied: 3 };

export const ApprovalsTab = ({ s }: { s: Sources }) => (
  <Loaded load={s.approvals} title="approvals">
    {as => (
      <CiguaTable title="Tool-call approvals" subtitle="Read-only. Decide in the Cigua console or with `cigua approvals`."
        options={{ paging: true, pageSize: 20 }} columns={approvalColumns}
        data={[...as].sort((a, b) => (approvalOrder[a.spec.status] ?? 9) - (approvalOrder[b.spec.status] ?? 9) || b.spec.created.localeCompare(a.spec.created))}
        emptyContent={<EmptyState missing="data" title="No approvals" description="ToolApprovals appear when guards use the Kubernetes state store (ADR-0027)." />} />
    )}
  </Loaded>
);

// ---------------------------------------------------------------- Agents

const policyColumns: TableColumn<AgentPolicy>[] = [
  { title: 'Policy', field: 'metadata.name', render: p => <ConsoleLink path={`/agents/${encodeURIComponent(p.metadata.name)}`}>{p.metadata.name}</ConsoleLink> },
  { title: 'Namespace', field: 'metadata.namespace' },
  { title: 'Agents', render: p => p.spec.agents.join(', ') },
  { title: 'Default', render: p => p.spec.defaultAction || 'block' },
  { title: 'Allow', render: p => dash(p.spec.allow?.map(rule).join(', ')) },
  { title: 'Require approval', render: p => dash(p.spec.requireApproval?.map(rule).join(', ')) },
  { title: 'Deny', render: p => dash(p.spec.deny?.map(rule).join(', ')) },
  { title: 'A2A peers', render: p => dash(p.spec.allowedPeers?.join(', ')) },
];

const quarantineColumns: TableColumn<AgentQuarantine>[] = [
  { title: 'Agent', field: 'spec.agent' },
  { title: 'Reason', field: 'spec.reason' },
  { title: 'Since', render: q => when(q.metadata.creationTimestamp) },
  { title: 'Until', render: q => (q.spec.until ? `${when(q.spec.until)}${isPast(q.spec.until) ? ' (ended)' : ''}` : 'until lifted') },
];

const grantColumns: TableColumn<AgentGrant>[] = [
  { title: 'Agent', field: 'spec.agent' },
  { title: 'Tools', render: g => g.spec.tools.map(rule).join(', ') },
  { title: 'Max calls', render: g => dash(g.spec.maxCalls) },
  { title: 'Session', render: g => dash(g.spec.session) },
  { title: 'Granted by', field: 'spec.grantedBy' },
  { title: 'Expires', render: g => `${when(g.spec.expiresAt)}${isPast(g.spec.expiresAt) ? ' (expired)' : ''}` },
];

export const AgentsTab = ({ s }: { s: Sources }) => (
  <>
    <Loaded load={s.quarantines} title="quarantines">
      {qs => (
        <CiguaTable title="Quarantines (kill switch)" subtitle="Lift with `cigua agent release` or by deleting the AgentQuarantine."
          options={{ paging: false }} columns={quarantineColumns} data={qs.filter(activeQuarantine)}
          emptyContent={<EmptyState missing="data" title="No agent is quarantined" />} />
      )}
    </Loaded>
    <Loaded load={s.policies} title="agent policies">
      {ps => (
        <CiguaTable title="Agent policies" options={{ paging: false }} columns={policyColumns} data={ps}
          emptyContent={<EmptyState missing="data" title="No AgentPolicies" description="Agents without one have no tool-call authorization (CG-POS-010)." />} />
      )}
    </Loaded>
    <Loaded load={s.grants} title="task grants">
      {gs => (
        <CiguaTable title="Task grants" options={{ paging: false }} columns={grantColumns} data={gs.filter(g => !isPast(g.spec.expiresAt))}
          emptyContent={<EmptyState missing="data" title="No live task grants" />} />
      )}
    </Loaded>
  </>
);

// ---------------------------------------------------------------- Findings

const views = [
  { name: 'high-severity-24h', label: 'High and critical, last 24h' },
  { name: 'detection-only-critical', label: 'Critical, detector below target or unmeasured' },
];

export const FindingsTab = () => {
  const api = useApi(ciguaApiRef);
  const [text, setText] = useState('since:24h');
  const [query, setQuery] = useState<FindingsQuery>({ q: 'since:24h' });
  const load = useLoad(() => api.searchFindings(query), [api, query.q, query.view]);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setQuery({ q: text });
  };
  return (
    <>
      <form onSubmit={submit} style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 12, flexWrap: 'wrap' }}>
        <label htmlFor="cigua-q">Query</label>
        <input id="cigua-q" value={text} onChange={e => setText(e.target.value)} style={{ flex: 1, minWidth: 280, padding: 8, font: 'inherit' }}
          placeholder="severity>=high since:24h agent:spiffe://…" />
        <button type="submit" style={{ padding: '8px 14px', font: 'inherit' }}>Search</button>
        <span>Saved views:</span>
        {views.map(v => (
          <button key={v.name} type="button" onClick={() => setQuery({ view: v.name })} style={{ padding: '6px 10px', font: 'inherit' }}>
            {v.label}
          </button>
        ))}
      </form>
      {load.loading ? (
        <Loaded load={load} title="findings">{() => null}</Loaded>
      ) : 'error' in load ? (
        <LoadError title="findings" error={load.error} />
      ) : (
        <CiguaTable title={query.view ? `Findings · view ${query.view}` : 'Findings'} subtitle="From the Cigua findings store (ADR-0028), newest 200"
          options={{ paging: true, pageSize: 25 }}
          columns={load.value.header.map((h, i) => ({
            title: h,
            render: (r: { cells: string[] }) =>
              h === 'uid' && r.cells[i] ? (
                <ConsoleLink path={`/findings/${encodeURIComponent(r.cells[i])}`}>{r.cells[i]}</ConsoleLink>
              ) : (
                displayValue(r.cells[i] ?? '')
              ),
          }))}
          data={load.value.rows.map(cells => ({ cells }))}
          emptyContent={<EmptyState missing="data" title="No findings match" />} />
      )}
    </>
  );
};

type RuleRow = AlertRule & { state: 'firing' | 'quiet' | 'never' };

/** ruleState is firing when the rule fired within its window (ADR-0030). */
export function ruleState(r: AlertRule, now = Date.now()): RuleRow['state'] {
  if (!r.last_fired) return 'never';
  const w = goDuration(r.window);
  return !Number.isNaN(w) && now - Date.parse(r.last_fired) < w ? 'firing' : 'quiet';
}

/** AlertsTab mirrors the console's alerts page: rules (firing first) and
 * suppressions. Read-only: changes go through `cigua suppressions`. */
export const AlertsTab = () => {
  const api = useApi(ciguaApiRef);
  const rules = useLoad(() => api.listAlertRules(), [api]);
  const sups = useLoad(() => api.listSuppressions(), [api]);
  const ruleColumns: TableColumn<RuleRow>[] = [
    { title: 'State', field: 'state' },
    { title: 'Rule', field: 'name' },
    { title: 'Counts', render: r => `view ${r.view}${r.query ? ` · ${r.query}` : ''}` },
    { title: 'Fires when', render: r => `≥ ${r.threshold} in ${shortDuration(r.window)}${r.cooldown ? `, then quiet for ${shortDuration(r.cooldown)}` : ''}` },
    { title: 'Severity', render: r => dash(r.severity) },
    { title: 'Channels', render: r => (r.channels ?? []).join(', ') || '–' },
    { title: 'Last fired', render: r => when(r.last_fired) },
  ];
  const supColumns: TableColumn<Suppression>[] = [
    { title: 'Hides', render: s => `${s.collection}: ${s.query}` },
    { title: 'Reason', field: 'reason' },
    { title: 'By', field: 'by' },
    { title: 'Expires', render: s => when(s.expires) },
    { title: 'Id', field: 'id' },
  ];
  const order = { firing: 0, quiet: 1, never: 2 };
  return (
    <>
      <Loaded load={rules} title="alert rules (the store needs store.alerts)">
        {rs => {
          const rows = rs.map(r => ({ ...r, state: ruleState(r) })).sort((a, b) => order[a.state] - order[b.state]);
          return (
            <CiguaTable filters={[{ column: 'State', type: 'select' }]} title="Alert rules" subtitle={`${rows.filter(r => r.state === 'firing').length} firing · from the Cigua findings store (ADR-0030)`}
              options={{ paging: false }} columns={ruleColumns} data={rows}
              emptyContent={<EmptyState missing="data" title="No alert rules" description="Give cigua-store a rules file (Helm store.alerts)." />} />
          );
        }}
      </Loaded>
      <Loaded load={sups} title="suppressions">
        {ss => (
          <CiguaTable title="Active suppressions" subtitle="Hidden from alerts, never from enforcement: a blocked request always counts. Change with cigua suppressions (approver key)."
            options={{ paging: false }} columns={supColumns}
            data={ss.filter(s => s.active).sort((a, b) => Date.parse(a.expires) - Date.parse(b.expires))}
            emptyContent={<EmptyState missing="data" title="No active suppressions" />} />
        )}
      </Loaded>
    </>
  );
};
