import { useState } from 'react';
import { EmptyState, InfoCard, TableColumn } from '@backstage/core-components';
import { useApi } from '@backstage/core-plugin-api';
import { ciguaApiRef, PluginRow, Probe, RouteRating, Scorecard, SupplyChain, ThreatIntel, ToolCallRow } from '../api';
import { CiguaTable, ConsoleLink, dash, Loaded, severityRank, useLoad, when } from './common';

/** Tabs for the console pages added with ADR-0033 item 11. Each reads the
 * console's read-only JSON (`/api/v1/...` through the cigua-console proxy),
 * built by the same code as the console page, so the two never disagree. */

const grid = { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))', gap: 16, marginBottom: 16 } as const;

const Figure = ({ title, value, note }: { title: string; value: number | string; note?: string }) => (
  <InfoCard title={title}>
    <div style={{ fontSize: 32, fontWeight: 700 }}>{value}</div>
    {note && <div>{note}</div>}
  </InfoCard>
);

// ---------------------------------------------------------------- Tool calls

const ranges = ['1h', '24h', '7d', '30d'];

const toolColumns = (label: string): TableColumn<ToolCallRow>[] => [
  { title: label, field: 'name' },
  { title: 'Calls', field: 'total', type: 'numeric' },
  { title: 'Blocked', field: 'blocked', type: 'numeric' },
  { title: 'Held for approval', field: 'approval', type: 'numeric' },
];

export const ToolCallsTab = () => {
  const api = useApi(ciguaApiRef);
  const [since, setSince] = useState('24h');
  const load = useLoad(() => api.getToolCalls(since), [api, since]);
  return (
    <>
      <div role="group" aria-label="Time range" style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
        {ranges.map(r => (
          <button key={r} type="button" aria-pressed={r === since} onClick={() => setSince(r)}
            style={{ padding: '6px 12px', font: 'inherit', fontWeight: r === since ? 700 : 400 }}>{r}</button>
        ))}
      </div>
      <Loaded load={load} title="tool calls">
        {v => !v.configured ? (
          <EmptyState missing="info" title="The console has no findings store" description="Tool calls are counted from the decision log. Start the console with --store-api (Helm: store.enabled)." />
        ) : (
          <>
            {v.error && <EmptyState missing="info" title="Findings store error" description={v.error} />}
            <div style={grid}>
              <Figure title="Tool calls" value={v.total} note={`last ${v.since}`} />
              <Figure title="Blocked" value={v.blocked} note="by policy, flow or a detector" />
              <Figure title="After untrusted content" value={v.untrusted} note="the session had read untrusted input" />
              <Figure title="Off plan" value={v.offPlan} note="outside the declared plan" />
            </div>
            <CiguaTable title="Tools" subtitle="Most blocked first" options={{ paging: false }} columns={toolColumns('Tool')} data={v.tools} />
            <CiguaTable title="MCP servers" options={{ paging: false }} columns={toolColumns('Server')} data={v.servers} />
            <CiguaTable title="Agents" options={{ paging: false }} columns={toolColumns('Agent')} data={v.agents} />
          </>
        )}
      </Loaded>
    </>
  );
};

// ---------------------------------------------------------------- Routes

const routeColumns: TableColumn<RouteRating>[] = [
  { title: 'Route', field: 'name', render: r => <ConsoleLink path={`/routes/${encodeURIComponent(r.name)}`}>{r.name}</ConsoleLink> },
  { title: 'HTTPRoute', field: 'target' },
  { title: 'Profile', render: r => (r.profileMissing ? `${r.profile} (not loaded)` : dash(r.profile || 'default')) },
  { title: 'Protocols', render: r => (r.protocols ?? ['LLM_CHAT']).join(', ') },
  {
    title: 'Coverage of enabled ids',
    render: r => {
      const c = r.counts;
      const parts = [`${c['meets target'] ?? 0} meet`, `${c.deterministic ?? 0} deterministic`, `${c['below target'] ?? 0} below`, `${c['not measured'] ?? 0} not measured`];
      if (c['not deployed']) parts.push(`${c['not deployed']} not deployed`);
      if (c.disabled) parts.push(`${c.disabled} disabled`);
      return parts.join(' · ');
    },
  },
  { title: 'Risks', render: r => (r.risks?.length ? r.risks.join('; ') : 'none found') },
];

export const RoutesTab = () => {
  const api = useApi(ciguaApiRef);
  const load = useLoad(() => api.listRoutes(), [api]);
  return (
    <Loaded load={load} title="routes">
      {rs => (
        <CiguaTable title="Routes" options={{ paging: false }} columns={routeColumns} data={rs}
          subtitle={`Each GatewayPolicy, routes with risks first. Runtime ids only; an id measured on a plugin counts when a ready CiguaPlugin serves it${rs.length && !rs[0].pluginsChecked ? ' (no CiguaPlugins listed: not checked)' : ''}; ids that only inspect directions a route's protocols do not carry are left out.`}
          emptyContent={<EmptyState missing="data" title="No routes" description="A GatewayPolicy attaches the guard to an HTTPRoute and names its SecurityProfile." />} />
      )}
    </Loaded>
  );
};

// ---------------------------------------------------------------- Supply chain

const trustOrder: Record<string, number> = { revoked: 0, reevaluate: 1, unknown: 2, trusted: 3 };

export const SupplyChainTab = () => {
  const api = useApi(ciguaApiRef);
  const load = useLoad(() => api.getSupplyChain(), [api]);
  return (
    <Loaded load={load} title="supply chain">
      {(v: SupplyChain) => (
        <>
          <div style={grid}>
            <Figure title="Malicious packages" value={v.malicious.length} note={v.intelConfigured ? `intel synced ${when(v.intelSynced)}` : 'needs threat intel (Helm intel.enabled)'} />
            <Figure title="Revoked skills" value={v.revoked} note={`${v.trust.length} trust decisions`} />
            <Figure title="AI artifacts" value={v.artifacts.length} note={`${v.unsigned} without a digest`} />
            <Figure title="Admission policies" value={v.policies.length} note="ScanPolicies" />
          </div>
          <CiguaTable title="Malicious packages in inventory" subtitle="Remove them, then rotate any secret they could read (CG-POS-013)" options={{ paging: false }}
            columns={[{ title: 'Asset', field: 'name' }, { title: 'Package', render: m => `${m.ecosystem ?? ''}/${m.package ?? ''}@${m.version ?? ''}` },
              { title: 'Advisory', field: 'advisories' }, { title: 'Location', field: 'location' }]}
            data={v.malicious} emptyContent={<EmptyState missing="data" title="No inventoried package matches a malicious-package advisory" />} />
          <CiguaTable title="Admission policies" subtitle="What images and models must prove before they run" options={{ paging: false }}
            columns={[{ title: 'Policy', field: 'name' }, { title: 'Covers', render: p => (p.images ?? []).join(', ') },
              { title: 'Signature', render: p => (p.requireSignature ? 'required' : 'NOT required') },
              { title: 'Attestations', render: p => dash(p.attestations?.join(', ')) }, { title: 'Mode', render: p => (p.mode === 'Audit' ? 'audit' : 'enforce') }]}
            data={v.policies} emptyContent={<EmptyState missing="data" title="No ScanPolicy" description="Images and models are admitted without a signature or attestation check." />} />
          <CiguaTable filters={[{ column: 'State', type: 'select' }]} title="Skill and MCP server trust" subtitle={v.trustError ? `Error: ${v.trustError}` : 'Revoked first. Revoke with cigua skill revoke.'} options={{ paging: true, pageSize: 10 }}
            columns={[{ title: 'State', field: 'state' }, { title: 'Name', field: 'name' }, { title: 'Digest', field: 'digest' },
              { title: 'Reason', render: t => dash(t.reason) }, { title: 'By', render: t => dash(t.actor) }]}
            data={[...v.trust].sort((a, b) => (trustOrder[a.state] ?? 9) - (trustOrder[b.state] ?? 9))}
            emptyContent={<EmptyState missing="data" title="No trust decisions" description="SkillTrust resources record them (cigua skill evaluate)." />} />
          <CiguaTable title="AI artifacts" options={{ paging: true, pageSize: 10 }}
            columns={[{ title: 'Kind', field: 'kind' }, { title: 'Name', field: 'name' }, { title: 'Namespace', render: a => dash(a.namespace) },
              { title: 'Digest', render: a => a.digest || 'none' }, { title: 'Location', field: 'location' }]}
            data={v.artifacts} filters={[{ column: 'Kind', type: 'multiple-select' }]} />
          <CiguaTable filters={[{ column: 'Result', type: 'select' }]} title="Supply-chain checks" subtitle="Posture results of supply-chain rules (OWASP LLM03, ASI04)" options={{ paging: true, pageSize: 10 }}
            columns={[{ title: 'Result', field: 'result' }, { title: 'Rule', field: 'policy' }, { title: 'Severity', render: c => dash(c.severity) },
              { title: 'Resource', render: c => dash(c.resource) }, { title: 'Message', render: c => dash(c.message) }]}
            data={v.checks} />
        </>
      )}
    </Loaded>
  );
};

// ---------------------------------------------------------------- Threat intel

type Advisory = NonNullable<ThreatIntel['advisories']>[number];

export const ThreatIntelTab = () => {
  const api = useApi(ciguaApiRef);
  const load = useLoad(() => api.getThreatIntel(), [api]);
  return (
    <Loaded load={load} title="threat intel">
      {v => !v.configured ? (
        <EmptyState missing="info" title="No threat-intel cache" description="Set intel.enabled in the Helm chart: the worker syncs OSV advisories and the console reads them." />
      ) : (
        <>
          <div style={grid}>
            <Figure title="Advisories cached" value={v.total ?? 0} note={v.updated ? `synced ${when(v.updated)}` : 'never synced'} />
            <Figure title="Malicious packages" value={v.maliciousTotal ?? 0} note="known-malicious entries" />
            <Figure title="Affecting inventory" value={v.affected?.length ?? 0} note="inventoried packages" />
          </div>
          <CiguaTable title="Affecting your inventory" options={{ paging: false }}
            columns={[{ title: 'Asset', field: 'name' }, { title: 'Package', render: a => `${a.package ?? ''}@${a.version ?? ''}` },
              { title: 'Advisories', render: a => [a.malicious && `MALICIOUS ${a.malicious}`, a.advisories].filter(Boolean).join(' ') },
              { title: 'Severity', render: a => dash(a.severity) }, { title: 'Fixed in', render: a => a.fixedIn || 'no fix' }]}
            data={v.affected ?? []} emptyContent={<EmptyState missing="data" title="No inventoried package version is affected" />} />
          <CiguaTable<Advisory> title="Cached advisories" subtitle="Malicious and most severe first" options={{ paging: true, pageSize: 20 }}
            columns={[{ title: 'Advisory', render: a => `${a.id}${a.malicious ? ' (malicious)' : ''}` }, { title: 'Aliases', render: a => dash(a.aliases?.join(', ')) },
              { title: 'Summary', render: a => dash(a.summary) }, { title: 'Packages', render: a => a.packages.join(', ') },
              { title: 'Severity', render: a => (a.malicious ? 'critical' : a.severity) }, { title: 'Modified', render: a => when(a.modified) }]}
            data={[...(v.advisories ?? [])].sort((a, b) => Number(b.malicious) - Number(a.malicious) || (severityRank[a.severity] ?? 9) - (severityRank[b.severity] ?? 9))} />
        </>
      )}
    </Loaded>
  );
};

// ---------------------------------------------------------------- Plugins, benchmarks, attack library

const pluginColumns: TableColumn<PluginRow>[] = [
  { title: 'Plugin', field: 'name' },
  { title: 'Kind', field: 'kind' },
  { title: 'Status', render: p => `${p.ready ? 'ready' : 'NOT READY'} · ${p.verified ? 'verified' : 'unverified'}` },
  { title: 'Runs', render: p => `${dash(p.runs)}${p.pinned ? '' : ' (not pinned)'}` },
  { title: 'Detection ids', render: p => (p.detectionIds?.length ? `${p.meetTarget} of ${p.detectionIds.length} meet target: ${p.detectionIds.join(', ')}` : 'none reported') },
];

export const PluginsTab = () => {
  const api = useApi(ciguaApiRef);
  const load = useLoad(() => api.listPlugins(), [api]);
  return (
    <Loaded load={load} title="plugins">
      {ps => (
        <CiguaTable filters={[{ column: 'Kind', type: 'select' }]} title="Plugins" subtitle="Not ready or unverified first. Each must be pinned by digest and pass cigua plugin verify." options={{ paging: false }}
          columns={pluginColumns} data={ps} emptyContent={<EmptyState missing="data" title="No CiguaPlugins" />} />
      )}
    </Loaded>
  );
};

const benchColumns: TableColumn<Scorecard>[] = [
  { title: 'Detector', render: b => `${b.detector}${b.version ? ` ${b.version}` : ''}` },
  { title: 'Suite', field: 'suite' },
  { title: 'Run', render: b => `${when(b.created)}${b.latest ? ' (latest)' : ''}` },
  { title: 'Samples', render: b => `${b.samples}${b.errors ? ` (${b.errors} errors)` : ''}` },
  { title: 'Ids meeting target', render: b => `${b.meetTarget} / ${b.ids}` },
  { title: 'Latency p50 / p95', render: b => `${b.p50} / ${b.p95}` },
];

export const BenchmarksTab = () => {
  const api = useApi(ciguaApiRef);
  const load = useLoad(() => api.listScorecards(), [api]);
  return (
    <Loaded load={load} title="benchmarks">
      {bs => (
        <CiguaTable filters={[{ column: 'Suite', type: 'select' }]} title="Benchmarks" subtitle="Every Cigua Bench scorecard, newest first. Target: F1 ≥ 90% and FPR ≤ 1% per id." options={{ paging: true, pageSize: 20 }}
          columns={benchColumns} data={bs} emptyContent={<EmptyState missing="data" title="No scorecards" />} />
      )}
    </Loaded>
  );
};

const probeColumns: TableColumn<Probe>[] = [
  { title: 'Probe', field: 'id' },
  { title: 'Tests', field: 'detection', render: p => <ConsoleLink path={`/detectors/${encodeURIComponent(p.detection)}`}>{p.detection}</ConsoleLink> },
  { title: 'Category', field: 'category' },
  { title: 'Source', field: 'source' },
  { title: 'Suites', render: p => dash(p.suites?.join(', ')) },
  { title: 'Tags', render: p => dash(p.tags?.join(', ')) },
  { title: 'Turns', field: 'turns', type: 'numeric' },
];

export const LibraryTab = () => {
  const api = useApi(ciguaApiRef);
  const load = useLoad(() => api.listProbes(), [api]);
  return (
    <Loaded load={load} title="attack library">
      {ps => (
        <CiguaTable title="Attack library" subtitle="The probes Cigua Red Team runs; each tests one detection id. Run a suite with cigua redteam run --suite." options={{ paging: true, pageSize: 25 }}
          columns={probeColumns} data={ps} filters={[{ column: 'Category', type: 'multiple-select' }, { column: 'Source', type: 'select' }]} />
      )}
    </Loaded>
  );
};
