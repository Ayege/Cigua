# Backstage plugin: Cigua

Shows Cigua's AI inventory (`AIAsset`), posture findings (PolicyReports
`cigua-ai-posture`) and red-team campaigns (`RedTeamCampaign` status) in
Backstage (CNCF Incubating, ADR-0008). Data comes through the Backstage
Kubernetes proxy; grant the Kubernetes plugin's service account read access to
`cigua.dev` and `wgpolicyk8s.io` resources.

```tsx
// packages/app/src/App.tsx
import { CiguaPage } from '@cigua/backstage-plugin-cigua';
<Route path="/cigua" element={<CiguaPage />} />
```

Type-check: `npm install && npm run tsc`.
