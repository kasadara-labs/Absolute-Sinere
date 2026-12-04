import { NgTemplateOutlet } from '@angular/common';
import { ChangeDetectionStrategy, Component, Directive, TemplateRef, computed, contentChild, inject, input, output, signal } from '@angular/core';
import { ApiError } from '../core/api-error';
import { LoadState } from '../core/loader';
import { Icon } from './icon';
import { ErrorState, Pager } from './ui';

export interface Column<T> {
  id: string;
  label: string;
  /** Client-side sort accessor. Only use on unpaged lists (the contract has no server sort parameter). */
  sort?: (row: T) => string | number | null | undefined;
  /** Visually hidden header (e.g. actions column) - still announced to screen readers. */
  srOnly?: boolean;
  numeric?: boolean;
}

export interface RowContext<T> { $implicit: T; index: number; }

/** Row template: `<ng-template [appRows]="items" let-row> <td>...</td> </ng-template>` */
@Directive({ selector: 'ng-template[appRows]' })
export class RowsDef<T extends { id: string | number }> {
  readonly appRows = input.required<readonly T[]>();
  readonly template = inject<TemplateRef<RowContext<T>>>(TemplateRef);
  static ngTemplateContextGuard<T extends { id: string | number }>(_dir: RowsDef<T>, _ctx: unknown): _ctx is RowContext<T> { return true; }
}

type SortDir = 'ascending' | 'descending';

/**
 * Table with loading skeleton, error/permission state, "no data" vs "no matches" empty states,
 * optional client-side sorting and server-side pagination.
 */
@Component({
  selector: 'app-data-table',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [NgTemplateOutlet, Icon, ErrorState, Pager],
  template: `
    @if (error(); as e) {
      @if (e.kind === 'forbidden' || !rows().length) {
        <app-error-state [error]="e" [what]="caption().toLowerCase()" (retry)="retry.emit()" />
      } @else {
        <div class="alert alert-error" role="alert"><app-icon name="alert" />
          <div><strong><span class="msg-code">{{ e.code }}</span> Refresh failed</strong>{{ e.userMessage }}
            <button type="button" class="btn btn-sm mt-2" (click)="retry.emit()">Retry</button></div></div>
      }
    }
    @if (!error() || (error()!.kind !== 'forbidden' && rows().length)) {
      <div class="table-wrap" [attr.aria-busy]="state() === 'loading'">
        <table class="table">
          <caption class="sr-only">{{ caption() }}@if (sort(); as s) {, sorted by {{ s.label }} {{ s.dir }}}</caption>
          <thead>
            <tr>
              @for (col of columns(); track col.id) {
                <th scope="col" [attr.aria-sort]="sort()?.id === col.id ? sort()!.dir : null" [class.num-col]="col.numeric">
                  @if (col.sort) {
                    <button type="button" class="th-sort" (click)="toggleSort(col)">
                      {{ col.label }}
                      <app-icon [name]="sort()?.id === col.id && sort()!.dir === 'descending' ? 'chevronDown' : 'chevronRight'" [size]="14"
                        [class.sort-active]="sort()?.id === col.id" [class.sort-asc]="sort()?.id === col.id && sort()!.dir === 'ascending'" />
                    </button>
                  } @else if (col.srOnly) {
                    <span class="sr-only">{{ col.label }}</span>
                  } @else {
                    {{ col.label }}
                  }
                </th>
              }
            </tr>
          </thead>
          <tbody>
            @if (state() === 'loading' && !rows().length) {
              @for (i of skeleton; track i) {
                <tr class="skeleton-row"><td [attr.colspan]="columns().length"><span class="skeleton"></span></td></tr>
              }
            }
            @if (rowsDef(); as def) {
              @for (row of sortedRows(); track row.id; let i = $index) {
                <tr><ng-container *ngTemplateOutlet="def.template; context: { $implicit: row, index: i }" /></tr>
              }
            }
          </tbody>
        </table>
        @if (state() === 'loading' && !rows().length) { <span class="sr-only" role="status">Loading {{ caption().toLowerCase() }}...</span> }
        @if (state() === 'ready' && !rows().length) {
          <div class="empty-state" role="status">
            @if (hasFilters()) {
              <app-icon name="search" [size]="28" />
              <h3>No matches</h3>
              <p>No {{ caption().toLowerCase() }} match the current filters.</p>
              <button type="button" class="btn btn-sm" (click)="clearFilters.emit()">Clear filters</button>
            } @else {
              <h3>{{ emptyTitle() }}</h3>
              @if (emptyText()) { <p>{{ emptyText() }}</p> }
              <ng-content select="[empty-action]" />
            }
          </div>
        }
      </div>
      @if (total() !== undefined && total()! > pageSize()) {
        <app-pager [total]="total()!" [page]="page()" [pageSize]="pageSize()" (pageChange)="pageChange.emit($event)" />
      }
    }`,
})
export class DataTable<T extends { id: string | number }> {
  readonly columns = input.required<readonly Column<T>[]>();
  readonly caption = input.required<string>();
  readonly state = input.required<LoadState>();
  readonly error = input<ApiError | undefined>();
  readonly hasFilters = input(false);
  readonly emptyTitle = input('Nothing here yet');
  readonly emptyText = input<string>();
  readonly total = input<number>();
  readonly page = input(1);
  readonly pageSize = input(25);
  readonly pageChange = output<number>();
  readonly clearFilters = output();
  readonly retry = output();

  protected readonly rowsDef = contentChild<RowsDef<T>>(RowsDef);
  protected readonly skeleton = [1, 2, 3];
  protected readonly sort = signal<{ id: string; label: string; dir: SortDir } | null>(null);
  protected readonly rows = computed<readonly T[]>(() => this.rowsDef()?.appRows() ?? []);

  protected readonly sortedRows = computed<readonly T[]>(() => {
    const rows = this.rows();
    const s = this.sort();
    const col = s ? this.columns().find(c => c.id === s.id) : undefined;
    if (!s || !col?.sort) return rows;
    const accessor = col.sort;
    const factor = s.dir === 'ascending' ? 1 : -1;
    return [...rows].sort((a, b) => {
      const va = accessor(a) ?? '';
      const vb = accessor(b) ?? '';
      if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * factor;
      return String(va).localeCompare(String(vb), undefined, { sensitivity: 'base', numeric: true }) * factor;
    });
  });

  protected toggleSort(col: Column<T>): void {
    const current = this.sort();
    const dir: SortDir = current?.id === col.id && current.dir === 'ascending' ? 'descending' : 'ascending';
    this.sort.set({ id: col.id, label: col.label, dir });
  }
}

export const TABLE = [DataTable, RowsDef] as const;
