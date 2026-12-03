import { createContext, ReactNode, useContext, useEffect, useState } from 'react';
import { CodeSnippet, EmptyState, Link, Progress, Table, TableColumn, TableProps, WarningPanel } from '@backstage/core-components';
import { ProxyNotConfiguredError } from '../api';

/** Load is the state of one data source; each tab loads its own. */
export type Load<T> = { loading: true } | { loading: false; value: T } | { loading: false; error: Error };

export function useLoad<T>(fn: () => Promise<T>, deps: unknown[]): Load<T> {
  const [state, setState] = useState<Load<T>>({ loading: true });
  useEffect(() => {
    let live = true;
    setState({ loading: true });
    fn()
      .then(value => live && setState({ loading: false, value }))
      .catch(e => live && setState({ loading: false, error: e instanceof Error ? e : new Error(String(e)) }));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return state;
}

const proxyConfig: Record<string, string> = {
  'cigua-console': `proxy:
  endpoints:
    /cigua-console:
      target: http://cigua-console.cigua-system.svc
      headers:
        Authorization: Bearer \${CIGUA_CONSOLE_API_TOKEN}
      allowedMethods: [GET]`,
  'cigua-store': `proxy:
  endpoints:
    /cigua-store:
      target: http://cigua-store.cigua-system.svc
      headers:
        Authorization: Bearer \${CIGUA_QUERY_KEY}
      allowedMethods: [GET]`,
};

/** LoadError shows a source failure inside its tab, with setup help when
 * the Backstage proxy entry is missing. */
export const LoadError = ({ title, error }: { title: string; error: Error }) => {
  if (error instanceof ProxyNotConfiguredError) {
    return (
      <EmptyState
        missing="info"
        title={`${title}: proxy not configured`}
        description={
          <>
            {error.message}. Add this to app-config.yaml and set the token in the Backstage backend environment
            (see the plugin README):
            <CodeSnippet language="yaml" text={proxyConfig[error.entry] ?? ''} />
          </>
        }
      />
    );
  }
  return <WarningPanel title={`Could not load ${title}`} message={error.message} />;
};

/** Loaded renders a source's value, its progress or its error. */
export function Loaded<T>({ load, title, children }: { load: Load<T>; title: string; children: (v: T) => ReactNode }) {
  if (load.loading) return <Progress />;
  if ('error' in load) return <LoadError title={title} error={load.error} />;
  return <>{children(load.value)}</>;
}

export const dash = (v: unknown) => (v === undefined || v === null || v === '' ? '–' : String(v));

export const pct = (f?: number) => (f === undefined ? '–' : `${Math.round(f * 1000) / 10}%`);

export const when = (t?: string) => (t ? new Date(t).toLocaleString() : '–');

export const isPast = (t?: string) => !!t && !Number.isNaN(Date.parse(t)) && Date.parse(t) < Date.now();

export const rule = (r: { server?: string; tool?: string }) => `${r.server || '*'}/${r.tool || '*'}`;

export const severityRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** goDuration parses a Go duration string such as "1h30m0s" into milliseconds (NaN if invalid). */
export function goDuration(s: string): number {
  const re = /(\d+(?:\.\d+)?)(h|m|s|ms)/g;
  const unit: Record<string, number> = { h: 3600e3, m: 60e3, s: 1e3, ms: 1 };
  let total = 0;
  let matched = '';
  for (const m of s.matchAll(re)) {
    total += parseFloat(m[1]) * unit[m[2]];
    matched += m[0];
  }
  return matched === s && s !== '' ? total : NaN;
}

/** shortDuration renders "1h0m0s" as "1h" and "10m0s" as "10m". */
export const shortDuration = (s?: string) => (s ? s.replace(/(\d[hm])0s$/, '$1').replace(/h0m$/, 'h') : '–');

/** ConsoleUrl is the browser-facing Cigua console URL (CiguaPage's
 * consoleUrl prop); empty when not set. */
export const ConsoleUrl = createContext('');

/** ConsoleLink links to a console page (record, asset, route, agent,
 * detector, campaign) when consoleUrl is set, and renders plain text
 * otherwise. The console asks for its own sign-in (gateway OIDC). */
export const ConsoleLink = ({ path, children }: { path: string; children: ReactNode }) => {
  const base = useContext(ConsoleUrl);
  if (!base) return <>{children}</>;
  return (
    <Link to={base.replace(/\/+$/, '') + path} target="_blank" rel="noopener noreferrer">
      {children}
    </Link>
  );
};

// ---------------------------------------------------------------- Tables

/** csvSafe neutralizes spreadsheet formulas (CSV injection): asset, tool and
 * advisory text comes from the cluster and must not run when opened. */
export function csvSafe(s: string): string {
  return /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
}

function csvCell(s: string): string {
  const v = csvSafe(s);
  return /[",\n\r]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
}

function byPath(row: unknown, path: string): unknown {
  return path.split('.').reduce<unknown>((o, k) => (o && typeof o === 'object' ? (o as Record<string, unknown>)[k] : undefined), row);
}

/** cellText is a column's plain value for a row: what render returns when
 * it is text, else the field's value. Arrays join with "; ". */
export function cellText<T extends object>(col: TableColumn<T>, row: T): string {
  let v: unknown;
  if (typeof col.render === 'function') {
    const r = col.render(row, 'row');
    if (typeof r === 'string' || typeof r === 'number' || typeof r === 'boolean') v = r;
  }
  if (v === undefined && typeof col.field === 'string') v = byPath(row, col.field);
  if (Array.isArray(v)) v = v.join('; ');
  return v === undefined || v === null ? '' : String(v);
}

/** exportRows turns rows into CSV or JSON with the visible columns' titles
 * as headers. */
export function exportRows<T extends object>(columns: TableColumn<T>[], rows: T[], format: 'csv' | 'json'): string {
  const cols = columns.filter(c => !c.hidden && c.export !== false && typeof c.title === 'string');
  const titles = cols.map(c => c.title as string);
  if (format === 'json') {
    return JSON.stringify(rows.map(r => Object.fromEntries(cols.map((c, i) => [titles[i], cellText(c, r)]))), null, 2);
  }
  return [titles, ...rows.map(r => cols.map(c => cellText(c, r)))].map(line => line.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

function slug(s: unknown): string {
  return (typeof s === 'string' ? s : 'table').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'table';
}

function download(name: string, ext: string, type: string, body: string) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([body], { type }));
  a.download = `cigua-${name}-${new Date().toISOString().slice(0, 10)}.${ext}`;
  a.click();
  URL.revokeObjectURL(a.href);
}

/** CiguaTable is Backstage's Table with search on and an export menu: CSV
 * or JSON of the rows that match the search and filters, every page. */
export function CiguaTable<T extends object>(props: TableProps<T>) {
  const name = slug(props.title);
  return (
    <Table<T>
      {...props}
      options={{
        ...props.options,
        search: true,
        exportAllData: true,
        exportMenu: [
          { label: 'Export CSV', exportFunc: (_c, data) => download(name, 'csv', 'text/csv', exportRows(props.columns, data as T[], 'csv')) },
          { label: 'Export JSON', exportFunc: (_c, data) => download(name, 'json', 'application/json', exportRows(props.columns, data as T[], 'json')) },
        ],
      }}
    />
  );
}
