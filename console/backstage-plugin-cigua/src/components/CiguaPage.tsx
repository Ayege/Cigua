import { Content, Header, Page, TabbedLayout } from '@backstage/core-components';
import {
  AgentsTab, ApprovalsTab, CoverageTab, FindingsTab, InventoryTab, OverviewTab, PostureTab, RedTeamTab, useSources,
} from './tabs';

/** CiguaPage is the Cigua console in Backstage: one tab per view, each
 * loading its own source so one failing source never blanks the page. */
export const CiguaPage = ({ cluster = 'default' }: { cluster?: string }) => {
  const s = useSources(cluster);
  return (
    <Page themeId="tool">
      <Header title="Cigua" subtitle={`AI security · cluster ${cluster}`} />
      <Content>
        <TabbedLayout>
          <TabbedLayout.Route path="/" title="Overview"><OverviewTab s={s} /></TabbedLayout.Route>
          <TabbedLayout.Route path="/posture" title="Posture"><PostureTab s={s} /></TabbedLayout.Route>
          <TabbedLayout.Route path="/inventory" title="Inventory"><InventoryTab s={s} /></TabbedLayout.Route>
          <TabbedLayout.Route path="/redteam" title="Red team"><RedTeamTab s={s} /></TabbedLayout.Route>
          <TabbedLayout.Route path="/coverage" title="Coverage"><CoverageTab s={s} /></TabbedLayout.Route>
          <TabbedLayout.Route path="/approvals" title="Approvals"><ApprovalsTab s={s} /></TabbedLayout.Route>
          <TabbedLayout.Route path="/agents" title="Agents"><AgentsTab s={s} /></TabbedLayout.Route>
          <TabbedLayout.Route path="/findings" title="Findings"><FindingsTab /></TabbedLayout.Route>
        </TabbedLayout>
      </Content>
    </Page>
  );
};
