import { DestroyRef, computed, inject, signal } from '@angular/core';
import { ActivatedRoute, Params, Router } from '@angular/router';
import { Observable, Subscription } from 'rxjs';
import { ApiError, toApiError } from './api-error';
import { DEFAULT_PAGE_SIZE } from './api.service';
import { Paged } from './models';

export type LoadState = 'idle' | 'loading' | 'ready' | 'error';

/** Signal-based async state for a single request; keeps the previous value while reloading to avoid flashing. */
export class Loader<T> {
  readonly state = signal<LoadState>('idle');
  readonly value = signal<T | undefined>(undefined);
  readonly error = signal<ApiError | undefined>(undefined);
  readonly loading = computed(() => this.state() === 'loading');
  private sub?: Subscription;

  constructor(private readonly source: () => Observable<T>, destroyRef: DestroyRef) {
    destroyRef.onDestroy(() => this.sub?.unsubscribe());
  }

  load(): void {
    this.sub?.unsubscribe();
    this.state.set('loading');
    this.error.set(undefined);
    this.sub = this.source().subscribe({
      next: v => { this.value.set(v); this.state.set('ready'); },
      error: (e: unknown) => { this.error.set(toApiError(e)); this.state.set('error'); },
    });
  }

  /** Optimistically replace the cached value after a successful mutation. */
  set(value: T): void { this.value.set(value); this.state.set('ready'); }
}

/** Must be called in an injection context (field initializer / constructor). */
export function loader<T>(source: () => Observable<T>, autoLoad = true): Loader<T> {
  const l = new Loader(source, inject(DestroyRef));
  if (autoLoad) l.load();
  return l;
}

/**
 * Server-paged list whose filters (q, page and any extra keys) live in the URL query string, so filters survive a
 * detail-page round trip and support deep links / back-forward navigation.
 */
export class PagedQuery<T> {
  readonly params = signal<Readonly<Record<string, string>>>({});
  readonly list: Loader<Paged<T>>;
  readonly page = computed(() => Math.max(1, Number(this.params()['page'] ?? '1') || 1));
  readonly hasFilters = computed(() => this.filterKeys.some(k => !!this.params()[k]));

  constructor(
    private readonly filterKeys: readonly string[],
    fetch: (query: Record<string, string | number>) => Observable<Paged<T>>,
    private readonly router: Router,
    private readonly route: ActivatedRoute,
    destroyRef: DestroyRef,
    pageSize: number,
  ) {
    this.list = new Loader(() => fetch({ ...this.params(), page: this.page(), pageSize }), destroyRef);
    const sub = route.queryParamMap.subscribe(map => {
      const next: Record<string, string> = {};
      for (const key of [...filterKeys, 'page']) {
        const v = map.get(key);
        if (v) next[key] = v;
      }
      this.params.set(next);
      this.list.load();
    });
    destroyRef.onDestroy(() => sub.unsubscribe());
  }

  get(key: string): string { return this.params()[key] ?? ''; }

  /** Applies filter changes and resets to page 1. */
  setFilters(changes: Record<string, string | null | undefined>): void {
    const queryParams: Params = { page: null };
    for (const [k, v] of Object.entries(changes)) queryParams[k] = v ? v : null;
    void this.router.navigate([], { relativeTo: this.route, queryParams, queryParamsHandling: 'merge' });
  }

  setPage(page: number): void {
    void this.router.navigate([], { relativeTo: this.route, queryParams: { page: page > 1 ? page : null }, queryParamsHandling: 'merge' });
  }

  clearFilters(): void {
    const queryParams: Params = { page: null };
    for (const k of this.filterKeys) queryParams[k] = null;
    void this.router.navigate([], { relativeTo: this.route, queryParams, queryParamsHandling: 'merge' });
  }

  reload(): void { this.list.load(); }
}

export function pagedQuery<T>(
  filterKeys: readonly string[],
  fetch: (query: Record<string, string | number>) => Observable<Paged<T>>,
  pageSize = DEFAULT_PAGE_SIZE,
): PagedQuery<T> {
  return new PagedQuery(filterKeys, fetch, inject(Router), inject(ActivatedRoute), inject(DestroyRef), pageSize);
}
