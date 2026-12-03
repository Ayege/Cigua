import { Content, Header, Page, TabbedLayout } from '@backstage/core-components';
import {
  AgentsTab, AlertsTab, ApprovalsTab, CoverageTab, FindingsTab, InventoryTab, OverviewTab, PostureTab, RedTeamTab, useSources,
} from './tabs';
import { ConsoleUrl } from './common';
import { BenchmarksTab, LibraryTab, PluginsTab, RoutesTab, SupplyChainTab, ThreatIntelTab, ToolCallsTab } from './protect';

/** CiguaPage is the Cigua console in Backstage: one tab per view, each
 * loading its own source so one failing source never blanks the page.
 * consoleUrl (the console's browser URL) turns ids and names into links to
 * the console's detail pages. */
export const CiguaPage = ({ cluster = 'default', consoleUrl = '' }: { cluster?: string; consoleUrl?: string }) => {
  const s = useSources(cluster);
  return (
    <Page themeId="tool">
      <Header title="Cigua" subtitle={`AI security · cluster ${cluster}`} />
      <Content>
        <ConsoleUrl.Provider value={consoleUrl}>
          <TabbedLayout>
            <TabbedLayout.Route path="/" title="Overview"><OverviewTab s={s} /></TabbedLayout.Route>
            <TabbedLayout.Route path="/posture" title="Posture"><PostureTab s={s} /></TabbedLayout.Route>
            <TabbedLayout.Route path="/inventory" title="Inventory"><InventoryTab s={s} /></TabbedLayout.Route>
            <TabbedLayout.Route path="/redteam" title="Red team"><RedTeamTab s={s} /></TabbedLayout.Route>
            <TabbedLayout.Route path="/coverage" title="Coverage"><CoverageTab s={s} /></TabbedLayout.Route>
            <TabbedLayout.Route path="/approvals" title="Approvals"><ApprovalsTab s={s} /></TabbedLayout.Route>
            <TabbedLayout.Route path="/agents" title="Agents"><AgentsTab s={s} /></TabbedLayout.Route>
            <TabbedLayout.Route path="/findings" title="Findings"><FindingsTab /></TabbedLayout.Route>
            <TabbedLayout.Route path="/alerts" title="Alerts"><AlertsTab /></TabbedLayout.Route>
            <TabbedLayout.Route path="/tool-calls" title="Tool calls"><ToolCallsTab /></TabbedLayout.Route>
            <TabbedLayout.Route path="/routes" title="Routes"><RoutesTab /></TabbedLayout.Route>
            <TabbedLayout.Route path="/supply-chain" title="Supply chain"><SupplyChainTab /></TabbedLayout.Route>
            <TabbedLayout.Route path="/intel" title="Threat intel"><ThreatIntelTab /></TabbedLayout.Route>
            <TabbedLayout.Route path="/plugins" title="Plugins"><PluginsTab /></TabbedLayout.Route>
            <TabbedLayout.Route path="/benchmarks" title="Benchmarks"><BenchmarksTab /></TabbedLayout.Route>
            <TabbedLayout.Route path="/library" title="Attack library"><LibraryTab /></TabbedLayout.Route>
          </TabbedLayout>
        </ConsoleUrl.Provider>
      </Content>
    </Page>
  );
};
