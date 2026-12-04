import { ChangeDetectionStrategy, Component, computed, input, output, signal } from '@angular/core';
import { PermissionInfo } from '../core/models';
import { Icon } from './icon';

export interface PermissionGroup { key: string; items: PermissionInfo[]; }

/** Resource part of "resource:action" / "resource.action" names; names without a separator form their own group. */
export function permissionResource(name: string): string {
  const i = name.search(/[:.]/);
  return i > 0 ? name.slice(0, i) : name;
}

/** Groups permissions by resource, sorted by resource then name. */
export function groupPermissions(perms: readonly PermissionInfo[]): PermissionGroup[] {
  const map = new Map<string, PermissionInfo[]>();
  for (const p of perms) {
    const key = permissionResource(p.name);
    const list = map.get(key);
    if (list) list.push(p); else map.set(key, [p]);
  }
  return [...map.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, items]) => ({ key, items: items.sort((x, y) => x.name.localeCompare(y.name)) }));
}

export function matchesPermission(p: PermissionInfo, q: string): boolean {
  return !q || p.name.toLowerCase().includes(q) || (p.description ?? '').toLowerCase().includes(q);
}

/**
 * Scalable permission selector: groups by resource, collapsed by default (checkboxes of a group are only rendered
 * while it is expanded or a search is active), instant search, "show selected only", per-group select/clear.
 */
@Component({
  selector: 'app-permission-picker',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [Icon],
  template: `
    <div class="perm-toolbar">
      <div class="field grow mb-0">
        <label [attr.for]="uid + '-q'">Search permissions</label>
        <input [id]="uid + '-q'" class="input" type="search" placeholder="Name or description" [value]="query()" (input)="onQuery($event)" />
      </div>
      <label class="check mb-0"><input type="checkbox" [checked]="selectedOnly()" (change)="selectedOnly.set(!selectedOnly())" /> Show selected only</label>
      <span class="small num" aria-live="polite"><strong>{{ selected().size }}</strong> of {{ permissions().length }} selected</span>
    </div>
    <div class="btn-row mb-2">
      <button type="button" class="btn btn-sm btn-ghost" (click)="expandAll()">Expand all</button>
      <button type="button" class="btn btn-sm btn-ghost" (click)="expanded.set(emptySet)">Collapse all</button>
    </div>
    @if (!visibleGroups().length) {
      <p class="muted">@if (permissions().length) { No permissions match. } @else { This application has no permissions yet. }</p>
    }
    <ul class="perm-groups">
      @for (g of visibleGroups(); track g.key) {
        <li class="perm-group">
          <div class="perm-group-head">
            <button type="button" class="perm-toggle" [attr.aria-expanded]="isOpen(g.key)" [attr.aria-controls]="uid + '-g-' + $index" (click)="toggle(g.key)">
              <app-icon [name]="isOpen(g.key) ? 'chevronDown' : 'chevronRight'" [size]="16" />
              <span class="mono">{{ g.key }}</span>
              <span class="small muted num">{{ g.selectedCount }} of {{ g.total }} selected</span>
            </button>
            @if (!disabled()) {
              <button type="button" class="btn btn-sm btn-ghost" (click)="setGroup(g, true)">Select all<span class="sr-only"> in {{ g.key }}</span></button>
              <button type="button" class="btn btn-sm btn-ghost" (click)="setGroup(g, false)">Clear<span class="sr-only"> {{ g.key }}</span></button>
            }
          </div>
          @if (isOpen(g.key)) {
            <fieldset class="plain-fieldset perm-items" [id]="uid + '-g-' + $index" [disabled]="disabled()">
              <legend class="sr-only">Permissions for {{ g.key }}</legend>
              @for (p of g.items; track p.id) {
                <label class="check"><input type="checkbox" [checked]="selected().has(p.id)" (change)="toggleOne(p.id, $event)" />
                  <span><span class="mono">{{ p.name }}</span>@if (p.description) { <br /><span class="small muted">{{ p.description }}</span> }</span></label>
              }
            </fieldset>
          }
        </li>
      }
    </ul>`,
})
export class PermissionPicker {
  private static seq = 0;
  readonly uid = `pp-${++PermissionPicker.seq}`;
  protected readonly emptySet: ReadonlySet<string> = new Set();

  readonly permissions = input.required<readonly PermissionInfo[]>();
  readonly selected = input.required<ReadonlySet<string>>();
  readonly disabled = input(false);
  readonly selectedChange = output<ReadonlySet<string>>();

  protected readonly query = signal('');
  protected readonly selectedOnly = signal(false);
  protected readonly expanded = signal<ReadonlySet<string>>(new Set());
  private readonly groups = computed(() => groupPermissions(this.permissions()));

  /** Groups after search / "selected only" filtering; `total` is the unfiltered group size. */
  protected readonly visibleGroups = computed(() => {
    const q = this.query().trim().toLowerCase();
    const onlySel = this.selectedOnly();
    const sel = this.selected();
    const out: (PermissionGroup & { total: number; selectedCount: number })[] = [];
    for (const g of this.groups()) {
      const items = g.items.filter(p => matchesPermission(p, q) && (!onlySel || sel.has(p.id)));
      if (items.length) out.push({ key: g.key, items, total: g.items.length, selectedCount: g.items.reduce((n, p) => n + (sel.has(p.id) ? 1 : 0), 0) });
    }
    return out;
  });

  protected isOpen(key: string): boolean { return this.query().trim() !== '' || this.selectedOnly() || this.expanded().has(key); }

  protected toggle(key: string): void {
    const next = new Set(this.expanded());
    if (next.has(key)) next.delete(key); else next.add(key);
    this.expanded.set(next);
  }

  protected expandAll(): void { this.expanded.set(new Set(this.groups().map(g => g.key))); }

  protected onQuery(e: Event): void { this.query.set(e.target instanceof HTMLInputElement ? e.target.value : ''); }

  protected toggleOne(id: string, e: Event): void {
    const on = e.target instanceof HTMLInputElement && e.target.checked;
    const next = new Set(this.selected());
    if (on) next.add(id); else next.delete(id);
    this.selectedChange.emit(next);
  }

  /** Applies to the group's currently visible (filtered) items. */
  protected setGroup(g: PermissionGroup, on: boolean): void {
    const next = new Set(this.selected());
    for (const p of g.items) { if (on) next.add(p.id); else next.delete(p.id); }
    this.selectedChange.emit(next);
  }
}
