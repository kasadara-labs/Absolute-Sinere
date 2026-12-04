import { inject } from '@angular/core';
import { EMPTY, expand, map, reduce } from 'rxjs';
import { ApiService, LOOKUP_PAGE_SIZE } from './api.service';
import { Loader, loader } from './loader';
import { APPLICATION_KIND_LABELS, ApplicationInfo } from './models';
import type { TypeaheadOption } from '../shared/typeahead';

/** Hard stop for the lookup (pages of LOOKUP_PAGE_SIZE); far above any realistic number of applications. */
const MAX_LOOKUP_PAGES = 50;

/**
 * Every application (all pages), for typeahead pickers and filters. Injection context only.
 * `includePlatform` adds the built-in platform application (only role pickers need it, for platform roles).
 */
export function applicationLookup(includePlatform = false): Loader<ApplicationInfo[]> {
  const api = inject(ApiService);
  const extra = includePlatform ? { includePlatform: true } : {};
  return loader(() => api.applications.list({ ...extra, pageSize: LOOKUP_PAGE_SIZE, page: 1 }).pipe(
    expand(p => p.page * p.pageSize < p.total && p.page < MAX_LOOKUP_PAGES
      ? api.applications.list({ ...extra, pageSize: LOOKUP_PAGE_SIZE, page: p.page + 1 }) : EMPTY),
    reduce<{ items: ApplicationInfo[] }, ApplicationInfo[]>((all, p) => all.concat(p.items), []),
    map(items => [...items].sort((a, b) => a.name.localeCompare(b.name))),
  ));
}

/** Typeahead options for applications: name, with kind and status as detail. */
export function applicationOptions(apps: readonly ApplicationInfo[] | undefined, opts: { allowPlatform?: boolean; kinds?: readonly string[] } = {}): TypeaheadOption[] {
  return (apps ?? [])
    .filter(a => (opts.allowPlatform ?? true) || a.kind !== 'Platform')
    .filter(a => !opts.kinds || opts.kinds.includes(a.kind))
    .map(a => ({
      id: a.id, label: a.name,
      detail: [APPLICATION_KIND_LABELS[a.kind] ?? a.kind, a.status !== 'Active' ? a.status : '', a.audience ?? ''].filter(Boolean).join(' | '),
    }));
}
