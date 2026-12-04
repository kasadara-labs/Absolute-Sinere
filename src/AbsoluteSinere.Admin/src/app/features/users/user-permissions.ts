import { ChangeDetectionStrategy, Component, DestroyRef, computed, effect, inject, input, signal } from '@angular/core';
import { of } from 'rxjs';
import { ApiService } from '../../core/api.service';
import { errorLine } from '../../core/api-error';
import { Loader } from '../../core/loader';
import { applicationLookup, applicationOptions } from '../../core/lookups';
import { AccessPermission, PermissionEffect, UserAccess } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { ToastService } from '../../core/ui.services';
import { Column, SHARED } from '../../shared';

type Choice = 'inherit' | PermissionEffect;
type Row = AccessPermission & { choice: Choice; changed: boolean; result: boolean };
const MAX_ROWS = 300;

/**
 * Effective permissions of one user in one application. Users inherit every permission of their roles;
 * a user-level Allow adds a permission no role gives, and a Deny removes one even when a role grants it.
 */
@Component({
  selector: 'app-user-permissions',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <section class="card" aria-labelledby="perm-h">
      <h2 id="perm-h">Permissions</h2>
      <p class="muted">Inherited from the user's roles. Choose Allow or Deny to make an exception for this user only; Deny always wins over roles.</p>
      <div class="toolbar">
        <app-typeahead ariaLabel="Application" placeholder="Search applications" [options]="apps()" [value]="appId()" (valueChange)="selectApp($event)" />
        <label class="sr-only" for="perm-q">Filter permissions</label>
        <input id="perm-q" class="input" type="search" placeholder="Filter by name or description" [value]="q()" (input)="setQ($event)" [disabled]="!appId()" />
        <label class="sr-only" for="perm-show">Show</label>
        <select id="perm-show" class="select" [value]="show()" (change)="setShow($event)" [disabled]="!appId()">
          <option value="all">All permissions</option><option value="effective">Effective only</option><option value="exceptions">Exceptions only</option>
        </select>
      </div>

      @if (appId()) {
        <app-async [state]="access.state()" [error]="access.error()" [hasValue]="!!access.value()" what="permissions" (retry)="access.load()">
          @if (access.value(); as a) {
            <p class="small">Roles in this application:
              @for (r of a.roles; track r.id) { <span class="badge" [class.badge-warning]="r.status !== 'Active'">{{ r.name }}@if (r.status !== 'Active') { (disabled) }</span> }
              @empty { <span class="muted">none</span> }
              <span class="muted"> | {{ effectiveCount() }} of {{ a.permissions.length }} permissions effective</span></p>
            @if (filtered().length > shown().length) {
              <p class="small muted">Showing the first {{ shown().length }} of {{ filtered().length }} matches. Filter to narrow the list.</p>
            }
            <app-data-table caption="Permissions" [columns]="cols" state="ready" emptyTitle="No permissions match"
              [emptyText]="a.permissions.length ? 'Change the filter.' : 'This application defines no permissions.'">
              <ng-template [appRows]="shown()" let-p>
                <td><span class="mono">{{ p.name }}</span>@if (p.description) { <div class="small muted">{{ p.description }}</div> }</td>
                <td>@for (r of p.inheritedFrom; track r) { <span class="badge">{{ r }}</span> } @empty { <span class="muted small">-</span> }</td>
                <td>
                  <label class="sr-only" [attr.for]="'ov-' + p.id">Exception for {{ p.name }}</label>
                  <select class="select" [id]="'ov-' + p.id" [value]="p.choice" (change)="choose(p, $event)" [disabled]="!session.canWrite()">
                    <option value="inherit">Inherit</option><option value="Allow">Allow</option><option value="Deny">Deny</option>
                  </select>
                  @if (p.changed) { <span class="small muted"> (unsaved)</span> }
                </td>
                <td><span class="badge" [class.badge-success]="p.result" [class.badge-error]="!p.result && (p.inheritedFrom.length || p.choice === 'Deny')">{{ p.result ? 'Granted' : 'Not granted' }}</span></td>
              </ng-template>
            </app-data-table>
            @if (session.canWrite()) {
              <div class="form-grid mt-3">
                <app-field label="Reason for these exceptions" [optional]="true" hint="Recorded in the audit log.">
                  <input class="input" [value]="reason()" (input)="setReason($event)" maxlength="400" />
                </app-field>
              </div>
              @if (saveError(); as e) { <p class="error-text" role="alert"><app-icon name="alert" [size]="14" /> {{ e }}</p> }
              <div class="btn-row">
                <button type="button" class="btn btn-primary" (click)="save()" [disabled]="!pendingCount() || saving()">
                  {{ saving() ? 'Saving...' : 'Save ' + pendingCount() + ' change' + (pendingCount() === 1 ? '' : 's') }}</button>
                <button type="button" class="btn btn-ghost" (click)="pending.set({})" [disabled]="!pendingCount() || saving()">Discard changes</button>
              </div>
            }
          }
        </app-async>
      }
    </section>`,
})
export class UserPermissions {
  private readonly api = inject(ApiService);
  private readonly toast = inject(ToastService);
  protected readonly session = inject(SessionService);
  readonly userId = input.required<string>();

  private readonly appsLoader = applicationLookup();
  protected readonly apps = computed(() => applicationOptions(this.appsLoader.value(), { allowPlatform: false }));
  protected readonly appId = signal('');
  protected readonly q = signal('');
  protected readonly show = signal<'all' | 'effective' | 'exceptions'>('all');
  protected readonly pending = signal<Record<string, Choice>>({});
  protected readonly reason = signal('');
  protected readonly saving = signal(false);
  protected readonly saveError = signal<string | null>(null);
  protected readonly access = new Loader<UserAccess | null>(() => this.appId() ? this.api.users.access(this.userId(), this.appId()) : of(null), inject(DestroyRef));

  protected readonly cols: Column<Row>[] = [
    { id: 'name', label: 'Permission', sort: p => p.name }, { id: 'via', label: 'Inherited from' },
    { id: 'ov', label: 'Exception', sort: p => p.choice }, { id: 'eff', label: 'Result', sort: p => (p.result ? 0 : 1) },
  ];

  private readonly rows = computed<Row[]>(() => {
    const pend = this.pending();
    return (this.access.value()?.permissions ?? []).map(p => {
      const saved: Choice = p.override ?? 'inherit';
      const choice = pend[p.id] ?? saved;
      const result = choice === 'Deny' ? false : choice === 'Allow' ? true : p.inheritedFrom.length > 0;
      return { ...p, choice, changed: choice !== saved, result };
    });
  });
  protected readonly filtered = computed(() => {
    const q = this.q().trim().toLowerCase();
    const show = this.show();
    return this.rows().filter(p =>
      (!q || p.name.toLowerCase().includes(q) || (p.description ?? '').toLowerCase().includes(q))
      && (show === 'all' || (show === 'effective' ? p.result : p.choice !== 'inherit')));
  });
  protected readonly shown = computed(() => this.filtered().slice(0, MAX_ROWS));
  protected readonly effectiveCount = computed(() => this.rows().filter(p => p.result).length);
  protected readonly pendingCount = computed(() => this.rows().filter(p => p.changed).length);

  constructor() {
    effect(() => { this.userId(); this.appId.set(''); this.pending.set({}); });
  }

  protected selectApp(id: string): void {
    this.appId.set(id);
    this.pending.set({});
    this.saveError.set(null);
    if (this.appId()) this.access.load();
  }

  protected setQ(e: Event): void { if (e.target instanceof HTMLInputElement) this.q.set(e.target.value); }
  protected setReason(e: Event): void { if (e.target instanceof HTMLInputElement) this.reason.set(e.target.value); }
  protected setShow(e: Event): void {
    if (e.target instanceof HTMLSelectElement && (e.target.value === 'all' || e.target.value === 'effective' || e.target.value === 'exceptions')) this.show.set(e.target.value);
  }

  protected choose(p: Row, e: Event): void {
    if (!(e.target instanceof HTMLSelectElement)) return;
    const v = e.target.value;
    const choice: Choice = v === 'Allow' || v === 'Deny' ? v : 'inherit';
    this.pending.update(m => ({ ...m, [p.id]: choice }));
  }

  hasUnsavedChanges(): boolean { return this.pendingCount() > 0; }

  protected save(): void {
    const changes = this.rows().filter(p => p.changed).map(p => ({
      permissionId: p.id, effect: p.choice === 'inherit' ? null : p.choice, reason: this.reason().trim() || undefined,
    }));
    if (!changes.length) return;
    this.saving.set(true);
    this.saveError.set(null);
    this.api.users.setOverrides(this.userId(), this.appId(), changes).subscribe({
      next: a => {
        this.saving.set(false);
        this.pending.set({});
        this.reason.set('');
        this.access.set(a);
        this.toast.success('S5018', `${changes.length} permission exception(s) saved. New tokens use them.`);
      },
      error: (e: unknown) => { this.saving.set(false); this.saveError.set(errorLine(e)); },
    });
  }
}
