import {
  createApiFactory, createPlugin, createRoutableExtension, createRouteRef, discoveryApiRef, fetchApiRef,
} from '@backstage/core-plugin-api';
import { thureonApiRef, ThureonClient } from './api';

export const rootRouteRef = createRouteRef({ id: 'thureon' });

export const thureonPlugin = createPlugin({
  id: 'thureon',
  apis: [
    createApiFactory({
      api: thureonApiRef,
      deps: { discoveryApi: discoveryApiRef, fetchApi: fetchApiRef },
      factory: ({ discoveryApi, fetchApi }) => new ThureonClient({ discoveryApi, fetchApi }),
    }),
  ],
  routes: { root: rootRouteRef },
});

export const ThureonPage = thureonPlugin.provide(
  createRoutableExtension({
    name: 'ThureonPage',
    component: () => import('./components/ThureonPage').then(m => m.ThureonPage),
    mountPoint: rootRouteRef,
  }),
);
