import { ChangeDetectionStrategy, Component, DestroyRef, ElementRef, computed, effect, inject, input, signal, viewChild } from '@angular/core';
import { NonNullableFormBuilder, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { of } from 'rxjs';
import { ApiService } from '../../core/api.service';
import { toApiError } from '../../core/api-error';
import { FormProblem, handleSaveError, opt, revealErrors } from '../../core/forms';
import { Loader } from '../../core/loader';
import { applicationLookup, applicationOptions } from '../../core/lookups';
import { BulkPermissionsResult, PermissionInfo, RoleInfo } from '../../core/models';
import { PermissionGroup, groupPermissions, matchesPermission } from '../../shared/permission-picker';

const PERMISSION_NAME = /^[A-Za-z0-9._:-]{1,200}$/;
import { SessionService } from '../../core/session.service';
import { ConfirmService, ToastService } from '../../core/ui.services';
import { Column, SHARED } from '../../shared';

@Component({
  selector: 'app-roles',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <app-page-header title="Roles and permissions" description="Application roles bundle permissions and are granted to users and service principals.">
      @if (session.canWrite() && applicationId()) { <button type="button" class="btn btn-primary" (click)="openCreate()"><app-icon name="plus" />New role</button> }
    </app-page-header>

    <div class="toolbar">
      <span class="label" id="roles-app-l">Application</span>
      <app-typeahead ariaLabel="Application" placeholder="Search applications" [options]="appOptions()" [value]="applicationId() ?? ''" [clearable]="false"
        (valueChange)="selectApp($event)" />
      @if (apps.error(); as e) { <span class="error-text">{{ e.userMessage }}</span> }
    </div>

    @if (!applicationId()) {
      <div class="card empty-state"><app-icon name="roles" [size]="28" /><h2>Choose an application</h2>
        <p>Roles and permissions are defined per application.</p></div>
    } @else {
      <div class="grid-2-wide">
        <section aria-labelledby="roles-h">
          <h2 id="roles-h">Roles</h2>
          <app-data-table caption="Roles" [columns]="roleCols" [state]="roles.state()" [error]="roles.error()" (retry)="roles.load()"
            emptyTitle="No roles yet" emptyText="Create a role, then choose which permissions it grants.">
            <ng-template [appRows]="roles.value() ?? []" let-r>
              <td><a [routerLink]="['/roles', r.id]"><strong>{{ r.name }}</strong></a>@if (r.description) { <div class="small muted">{{ r.description }}</div> }</td>
              <td><app-status [value]="r.status" /></td>
              <td class="num">{{ r.permissions.length }}</td>
              <td class="num">{{ r.assignmentCount }}</td>
              <td class="row-actions">@if (session.canWrite()) {
                <button type="button" class="btn btn-sm" (click)="toggle(r)">{{ r.status === 'Active' ? 'Disable' : 'Enable' }}<span class="sr-only"> role {{ r.name }}</span></button>
                <button type="button" class="btn btn-sm btn-ghost" (click)="remove(r)"><app-icon name="trash" [size]="16" /><span class="sr-only">Delete role {{ r.name }}</span></button>
              }</td>
            </ng-template>
          </app-data-table>
        </section>
        <section aria-labelledby="perm-h">
          <h2 id="perm-h">Permission catalogue</h2>
          @if (session.canWrite()) {
            <form class="inline-form" [formGroup]="permForm" (ngSubmit)="addPermission()" novalidate aria-label="Add permission">
              <app-field label="Permission name" [required]="true" hint="e.g. invoices.approve"><input appControl class="input mono" formControlName="name" spellcheck="false" /></app-field>
              <app-field label="Description" [optional]="true"><input appControl class="input" formControlName="description" /></app-field>
              <button type="submit" class="btn" [disabled]="busy()"><app-icon name="plus" />Add</button>
              <button type="button" class="btn btn-ghost" (click)="openBulk()"><app-icon name="upload" />Bulk add</button>
            </form>
            <app-form-errors [problem]="permErrors()" />
            @if (bulkResult(); as r) {
              <div class="alert alert-success" role="status"><app-icon name="check" />
                <div><strong><span class="msg-code">S5012</span> Bulk created</strong>
                  Created {{ r.created.length }}, skipped {{ r.skipped.length }} that already existed.
                  @if (r.skipped.length) { <div class="small mono">Skipped: {{ r.skipped.slice(0, 20).join(', ') }}{{ r.skipped.length > 20 ? ' ...' : '' }}</div> }
                  <button type="button" class="btn btn-sm btn-ghost mt-2" (click)="bulkResult.set(null)">Dismiss</button></div></div>
            }
          }
          <div class="perm-toolbar">
            <div class="field grow mb-0">
              <label for="cat-q">Search permissions</label>
              <input id="cat-q" class="input" type="search" placeholder="Name or description" [value]="catQuery()" (input)="onCatQuery($event)" />
            </div>
            <span class="small num" aria-live="polite">{{ catTotal() }} permissions in {{ catGroups().length }} resources</span>
          </div>
          @if (permissions.error(); as e) { <app-error-state [error]="e" what="permissions" (retry)="permissions.load()" /> }
          @if (permissions.loading() && !permissions.value()) { <p class="muted" role="status">Loading permissions...</p> }
          @if (permissions.value() && !catTotal()) {
            <div class="empty-state"><h3>No permissions</h3><p>Define the capabilities this application checks for, one at a time or in bulk.</p></div>
          } @else if (permissions.value() && !catVisible().length) {
            <div class="empty-state" role="status"><h3>No matches</h3><button type="button" class="btn btn-sm" (click)="catQuery.set('')">Clear search</button></div>
          }
          <ul class="perm-groups">
            @for (g of catVisible(); track g.key; let gi = $index) {
              <li class="perm-group">
                <div class="perm-group-head">
                  <button type="button" class="perm-toggle" [attr.aria-expanded]="catIsOpen(g.key)" [attr.aria-controls]="'cat-g-' + gi" (click)="catToggle(g.key)">
                    <app-icon [name]="catIsOpen(g.key) ? 'chevronDown' : 'chevronRight'" [size]="16" />
                    <span class="mono">{{ g.key }}</span><span class="badge">{{ g.items.length }}</span>
                  </button>
                </div>
                @if (catIsOpen(g.key)) {
                  <ul class="perm-items plain-list" [id]="'cat-g-' + gi">
                    @for (p of g.items; track p.id) {
                      <li><span class="grow"><span class="mono">{{ p.name }}</span>@if (p.description) { <span class="small muted"> - {{ p.description }}</span> }</span>
                        @if (session.canWrite()) {
                          <button type="button" class="btn btn-sm btn-ghost" (click)="removePermission(p)"><app-icon name="trash" [size]="16" /><span class="sr-only">Delete permission {{ p.name }}</span></button>
                        }</li>
                    }
                  </ul>
                }
              </li>
            }
          </ul>
        </section>
      </div>
    }

    <dialog class="modal" #bulkDlg aria-labelledby="bulk-h">
      <form (submit)="$event.preventDefault(); bulkAdd()" novalidate>
        <h2 id="bulk-h">Bulk add permissions</h2>
        <app-form-errors [problem]="bulkErrors()" />
        <div class="field">
          <label for="bulk-names">Permission names <span class="req" aria-hidden="true">*</span></label>
          <textarea id="bulk-names" class="textarea" rows="10" spellcheck="false" [value]="bulkText()" (input)="onBulkText($event)"
            placeholder="invoices:read&#10;invoices:write&#10;invoices:approve" aria-describedby="bulk-hint bulk-err" [attr.aria-invalid]="bulkInvalid().length ? 'true' : null"></textarea>
          <span class="hint" id="bulk-hint">One per line, up to 1000. Letters, digits and . _ : - only. Use resource:action (e.g. invoices:approve) so they group by resource. Existing names are skipped.</span>
          <span class="error-text" id="bulk-err">@if (bulkInvalid().length) { <app-icon name="alert" [size]="14" /> Invalid: {{ bulkInvalid().slice(0, 5).join(', ') }}{{ bulkInvalid().length > 5 ? ' and ' + (bulkInvalid().length - 5) + ' more' : '' }} }</span>
          <span class="small muted num">{{ bulkNames().length }} valid name(s)</span>
        </div>
        <div class="field">
          <label for="bulk-desc">Description for all <span class="muted small">(optional)</span></label>
          <input id="bulk-desc" class="input" [value]="bulkDesc()" (input)="onBulkDesc($event)" />
        </div>
        <div class="btn-row dialog-actions">
          <button type="button" class="btn" (click)="bulkDlg.close()">Cancel</button>
          <button type="submit" class="btn btn-primary" [disabled]="busy() || !bulkNames().length || bulkInvalid().length > 0 || bulkNames().length > 1000">{{ busy() ? 'Adding...' : 'Add ' + bulkNames().length + ' permission(s)' }}</button>
        </div>
      </form>
    </dialog>

    <dialog class="modal" #createDlg aria-labelledby="new-role-h">
      <form [formGroup]="roleForm" (ngSubmit)="create()" novalidate>
        <h2 id="new-role-h">New role</h2>
        <app-form-errors [problem]="roleErrors()" />
        <app-field label="Role name" [required]="true" hint="e.g. Approver"><input appControl class="input" formControlName="name" autocomplete="off" /></app-field>
        <app-field label="Description" [optional]="true"><input appControl class="input" formControlName="description" /></app-field>
        <div class="btn-row dialog-actions">
          <button type="button" class="btn" (click)="createDlg.close()">Cancel</button>
          <button type="submit" class="btn btn-primary" [disabled]="busy()">{{ busy() ? 'Creating...' : 'Create role' }}</button>
        </div>
      </form>
    </dialog>`,
})
export class RolesPage {
  private readonly api = inject(ApiService);
  private readonly router = inject(Router);
  private readonly toast = inject(ToastService);
  private readonly confirm = inject(ConfirmService);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly fb = inject(NonNullableFormBuilder);
  private readonly destroyRef = inject(DestroyRef);
  protected readonly session = inject(SessionService);
  /** `?applicationId=` query param (component input binding). */
  readonly applicationId = input<string>();

  protected readonly apps = applicationLookup();
  protected readonly appOptions = computed(() => applicationOptions(this.apps.value()));
  protected readonly roles = new Loader<RoleInfo[]>(() => { const a = this.applicationId(); return a ? this.api.roles.list(a) : of([]); }, this.destroyRef);
  protected readonly permissions = new Loader<PermissionInfo[]>(() => { const a = this.applicationId(); return a ? this.api.permissions.list(a) : of([]); }, this.destroyRef);
  protected readonly busy = signal(false);
  protected readonly permErrors = signal<FormProblem | null>(null);
  protected readonly roleErrors = signal<FormProblem | null>(null);
  private readonly createDlg = viewChild.required<ElementRef<HTMLDialogElement>>('createDlg');
  private readonly bulkDlg = viewChild.required<ElementRef<HTMLDialogElement>>('bulkDlg');

  // Catalogue (scales to hundreds of permissions: grouped by resource, collapsed, rendered only when open)
  protected readonly catQuery = signal('');
  private readonly catOpen = signal<ReadonlySet<string>>(new Set());
  private readonly catAll = computed(() => groupPermissions(this.permissions.value() ?? []));
  protected readonly catTotal = computed(() => (this.permissions.value() ?? []).length);
  protected readonly catGroups = this.catAll;
  protected readonly catVisible = computed<PermissionGroup[]>(() => {
    const q = this.catQuery().trim().toLowerCase();
    if (!q) return this.catAll();
    return this.catAll().map(g => ({ key: g.key, items: g.items.filter(p => matchesPermission(p, q)) })).filter(g => g.items.length);
  });

  // Bulk add
  protected readonly bulkText = signal('');
  protected readonly bulkDesc = signal('');
  protected readonly bulkErrors = signal<FormProblem | null>(null);
  protected readonly bulkResult = signal<BulkPermissionsResult | null>(null);
  private readonly bulkLines = computed(() => [...new Set(this.bulkText().split(/\r?\n/).map(l => l.trim()).filter(Boolean))]);
  protected readonly bulkNames = computed(() => this.bulkLines().filter(n => PERMISSION_NAME.test(n)));
  protected readonly bulkInvalid = computed(() => this.bulkLines().filter(n => !PERMISSION_NAME.test(n)));

  protected readonly permForm = this.fb.group({ name: ['', [Validators.required, Validators.maxLength(200)]], description: [''] });
  protected readonly roleForm = this.fb.group({ name: ['', [Validators.required, Validators.maxLength(200)]], description: [''] });

  protected readonly roleCols: Column<RoleInfo>[] = [
    { id: 'name', label: 'Role', sort: r => r.name }, { id: 'status', label: 'Status', sort: r => r.status },
    { id: 'perms', label: 'Permissions', numeric: true, sort: r => r.permissions.length }, { id: 'assign', label: 'Assignments', numeric: true, sort: r => r.assignmentCount },
    { id: 'x', label: 'Actions', srOnly: true },
  ];

  constructor() {
    effect(() => { this.applicationId(); this.roles.load(); this.permissions.load(); });
  }

  protected catIsOpen(key: string): boolean { return this.catQuery().trim() !== '' || this.catOpen().has(key); }
  protected catToggle(key: string): void {
    const next = new Set(this.catOpen());
    if (next.has(key)) next.delete(key); else next.add(key);
    this.catOpen.set(next);
  }
  protected onCatQuery(e: Event): void { this.catQuery.set(e.target instanceof HTMLInputElement ? e.target.value : ''); }
  protected onBulkText(e: Event): void { this.bulkText.set(e.target instanceof HTMLTextAreaElement ? e.target.value : ''); }
  protected onBulkDesc(e: Event): void { this.bulkDesc.set(e.target instanceof HTMLInputElement ? e.target.value : ''); }

  protected openBulk(): void {
    this.bulkErrors.set(null);
    this.bulkDlg().nativeElement.showModal();
  }

  protected bulkAdd(): void {
    const appId = this.applicationId();
    const names = this.bulkNames();
    if (!appId || !names.length || this.bulkInvalid().length || names.length > 1000) return;
    this.busy.set(true);
    this.bulkErrors.set(null);
    this.api.permissions.bulk({ applicationId: appId, names, description: opt(this.bulkDesc()) }).subscribe({
      next: r => {
        this.busy.set(false);
        this.bulkDlg().nativeElement.close();
        this.bulkText.set('');
        this.bulkDesc.set('');
        this.bulkResult.set(r);
        this.toast.success('S5012', `${r.created.length} permission(s) created, ${r.skipped.length} skipped.`);
        this.permissions.load();
      },
      error: (e: unknown) => {
        this.busy.set(false);
        const err = toApiError(e);
        this.bulkErrors.set({ code: err.code, messages: [Object.values(err.fieldErrors).flat().join(' ') || err.userMessage] });
      },
    });
  }

  protected selectApp(id: string): void {
    void this.router.navigate([], { queryParams: { applicationId: id || null } });
  }

  protected openCreate(): void {
    this.roleForm.reset();
    this.roleErrors.set(null);
    this.createDlg().nativeElement.showModal();
  }

  protected create(): void {
    const appId = this.applicationId();
    if (!appId) return;
    this.roleErrors.set(null);
    const dlg = this.createDlg().nativeElement;
    if (this.roleForm.invalid) { revealErrors(this.roleForm, dlg); return; }
    const v = this.roleForm.getRawValue();
    this.busy.set(true);
    this.api.roles.create({ applicationId: appId, name: v.name.trim(), description: opt(v.description) }).subscribe({
      next: r => { this.busy.set(false); dlg.close(); this.toast.success('S5002', `Role ${r.name} created.`); void this.router.navigate(['/roles', r.id]); },
      error: (e: unknown) => { this.busy.set(false); this.roleErrors.set(handleSaveError(this.roleForm, toApiError(e), dlg)); },
    });
  }

  protected async toggle(r: RoleInfo): Promise<void> {
    const enable = r.status !== 'Active';
    if (!enable && !(await this.confirm.confirm({
      title: `Disable role ${r.name}?`, message: `${r.assignmentCount} assignment(s) stop granting this role's permissions in newly issued tokens.`,
      confirmLabel: 'Disable role', danger: true,
    }))) return;
    this.api.roles.update(r.id, { name: r.name, description: r.description, status: enable ? 'Active' : 'Disabled' }).subscribe({
      next: () => { this.toast.success(enable ? 'S5004' : 'S5005', `Role ${enable ? 'enabled' : 'disabled'}.`); this.roles.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  protected async remove(r: RoleInfo): Promise<void> {
    if (!(await this.confirm.confirm({
      title: `Delete role ${r.name}?`, message: `The role and its ${r.assignmentCount} assignment(s) are permanently deleted. This cannot be undone.`,
      confirmLabel: 'Delete role', danger: true, requireText: r.assignmentCount > 0 ? r.name : undefined,
    }))) return;
    this.api.roles.delete(r.id).subscribe({
      next: () => { this.toast.success('S5003', 'Role deleted.'); this.roles.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  protected addPermission(): void {
    const appId = this.applicationId();
    if (!appId) return;
    this.permErrors.set(null);
    if (this.permForm.invalid) { revealErrors(this.permForm, this.host.nativeElement); return; }
    const v = this.permForm.getRawValue();
    this.busy.set(true);
    this.api.permissions.create({ applicationId: appId, name: v.name.trim(), description: opt(v.description) }).subscribe({
      next: p => { this.busy.set(false); this.permForm.reset(); this.toast.success('S5002', `Permission ${p.name} added.`); this.permissions.load(); },
      error: (e: unknown) => { this.busy.set(false); this.permErrors.set(handleSaveError(this.permForm, toApiError(e), this.host.nativeElement)); },
    });
  }

  protected async removePermission(p: PermissionInfo): Promise<void> {
    if (!(await this.confirm.confirm({
      title: `Delete permission ${p.name}?`, message: 'Roles that grant it lose it immediately; tokens issued afterwards will not contain it.',
      confirmLabel: 'Delete permission', danger: true,
    }))) return;
    this.api.permissions.delete(p.id).subscribe({
      next: () => { this.toast.success('S5003', 'Permission deleted.'); this.permissions.load(); this.roles.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }
}
