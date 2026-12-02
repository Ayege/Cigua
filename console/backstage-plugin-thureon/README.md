# Backstage plugin: Thureon

Shows Thureon's AI inventory (`AIAsset`), posture findings (PolicyReports
`thureon-ai-posture`) and red-team campaigns (`RedTeamCampaign` status) in
Backstage (CNCF Incubating, ADR-0008). Data comes through the Backstage
Kubernetes proxy; grant the Kubernetes plugin's service account read access to
`thureon.dev` and `wgpolicyk8s.io` resources.

```tsx
// packages/app/src/App.tsx
import { ThureonPage } from '@thureon/backstage-plugin-thureon';
<Route path="/thureon" element={<ThureonPage />} />
```

Type-check: `npm install && npm run tsc`.
