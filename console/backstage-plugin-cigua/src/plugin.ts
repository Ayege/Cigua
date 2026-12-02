import {
  createApiFactory, createPlugin, createRoutableExtension, createRouteRef, discoveryApiRef, fetchApiRef,
} from '@backstage/core-plugin-api';
import { ciguaApiRef, CiguaClient } from './api';

export const rootRouteRef = createRouteRef({ id: 'cigua' });

export const ciguaPlugin = createPlugin({
  id: 'cigua',
  apis: [
    createApiFactory({
      api: ciguaApiRef,
      deps: { discoveryApi: discoveryApiRef, fetchApi: fetchApiRef },
      factory: ({ discoveryApi, fetchApi }) => new CiguaClient({ discoveryApi, fetchApi }),
    }),
  ],
  routes: { root: rootRouteRef },
});

export const CiguaPage = ciguaPlugin.provide(
  createRoutableExtension({
    name: 'CiguaPage',
    component: () => import('./components/CiguaPage').then(m => m.CiguaPage),
    mountPoint: rootRouteRef,
  }),
);
