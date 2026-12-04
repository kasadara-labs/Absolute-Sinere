import { ChangeDetectionStrategy, Component, DestroyRef, ElementRef, computed, effect, inject, input, signal } from '@angular/core';
import { NonNullableFormBuilder, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { of } from 'rxjs';
import { ApiService } from '../../core/api.service';
import { errorLine, toApiError } from '../../core/api-error';
import { FormProblem, handleSaveError, opt, revealErrors } from '../../core/forms';
import { Loader } from '../../core/loader';
import { ApplicationInfo, PermissionInfo, PrincipalResult, RoleAssignment, RoleInfo, Status } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { ConfirmService, ToastService } from '../../core/ui.services';
import { Column, SHARED } from '../../shared';
import { PrincipalPicker } from '../../shared/pickers';
import { PermissionPicker } from '../../shared/permission-picker';

@Component({
  selector: 'app-role-detail',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED, PrincipalPicker, PermissionPicker],
  template: `
    <app-async [state]="role.state()" [error]="role.error()" [hasValue]="!!role.value()" what="role" (retry)="role.load()">
      @if (role.value(); as r) {
        <app-page-header [title]="r.name" [description]="r.description" backLabel="Roles and permissions" [backLink]="'/roles'">
          <span meta class="btn-row mt-2"><app-status [value]="r.status" /><span class="small muted">Application: <a [routerLink]="['/applications', r.applicationId]">{{ r.applicationName }}</a></span></span>
          @if (session.canWrite()) { <button type="button" class="btn btn-danger" (click)="remove(r)"><app-icon name="trash" />Delete role</button> }
        </app-page-header>

        <div class="stack">
          <section class="card" aria-labelledby="details-h">
            <h2 id="details-h">Details</h2>
            <form [formGroup]="form" (ngSubmit)="save(r)" novalidate>
              <app-form-errors [problem]="formErrors()" />
              <app-field label="Name" [required]="true"><input appControl class="input" formControlName="name" /></app-field>
              <app-field label="Description" [optional]="true"><input appControl class="input" formControlName="description" /></app-field>
              <app-field label="Status">
                <select appControl class="select" formControlName="status"><option value="Active">Active</option><option value="Disabled">Disabled</option></select>
              </app-field>
              @if (session.canWrite()) { <button type="submit" class="btn btn-primary" [disabled]="busy() || form.pristine">Save details</button> }
            </form>
          </section>

          <section class="card" aria-labelledby="perm-h">
            <div class="card-header"><h2 id="perm-h">Permissions granted by this role</h2></div>
            @if (permissions.error(); as e) { <app-error-state [error]="e" what="permissions" (retry)="permissions.load()" /> }
            @if (permissions.value(); as perms) {
              @if (!perms.length) {
                <p class="muted">This application has no permissions yet. <a routerLink="/roles" [queryParams]="{ applicationId: r.applicationId }">Add some</a>.</p>
              } @else {
                <app-permission-picker [permissions]="perms" [selected]="checked()" [disabled]="!session.canWrite()" (selectedChange)="checked.set($event)" />
              }
            } @else if (permissions.loading()) { <p class="muted" role="status">Loading permissions...</p> }
            @if (session.canWrite() && permissions.value()?.length) {
              <div class="btn-row"><button type="button" class="btn btn-primary" (click)="savePerms(r)" [disabled]="busy() || !permsDirty()">Save permissions</button>
                @if (permsDirty()) { <span class="small muted">Unsaved changes</span> }</div>
            }
          </section>
        </div>

        <section class="card" aria-labelledby="asg-h">
          <h2 id="asg-h">Assignments</h2>
          @if (session.canWrite()) {
            <div class="mapping-form"><app-principal-picker label="Assign to user or service principal" (selected)="assign(r, $event)" /></div>
            @if (app.value()?.kind === 'Platform') {
              <p class="hint">This is a platform role. It can only be assigned to IdP users (and service principals); app users are rejected. Change the user type on the user page first.</p>
            }
            @if (assignError(); as e) { <p class="error-text" role="alert"><app-icon name="alert" [size]="14" /> {{ e }}</p> }
          }
          <app-data-table caption="Role assignments" [columns]="asgCols" [state]="assignments.state()" [error]="assignments.error()" (retry)="assignments.load()"
            emptyTitle="Not assigned" emptyText="Search for a user or service principal above to grant this role.">
            <ng-template [appRows]="assignments.value() ?? []" let-a>
              <td>@if (a.principalType === 'User') { <a [routerLink]="['/users', a.principalId]">{{ a.principalName }}</a> } @else { {{ a.principalName }} }</td>
              <td>{{ a.principalType === 'User' ? 'User' : 'Service principal' }}</td>
              <td>{{ a.source }}</td>
              <td [title]="a.grantedAt | isoUtc">{{ a.grantedAt | dateTime }}@if (a.grantedBy) { <div class="small muted">by {{ a.grantedBy }}</div> }</td>
              <td class="row-actions">@if (session.canWrite()) {
                <button type="button" class="btn btn-sm" (click)="unassign(a)">Remove<span class="sr-only"> {{ a.principalName }}</span></button>
              }</td>
            </ng-template>
          </app-data-table>
        </section>
      }
    </app-async>`,
})
export class RoleDetailPage {
  private readonly api = inject(ApiService);
  private readonly router = inject(Router);
  private readonly toast = inject(ToastService);
  private readonly confirm = inject(ConfirmService);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly destroyRef = inject(DestroyRef);
  protected readonly session = inject(SessionService);
  readonly id = input.required<string>();

  protected readonly role = new Loader<RoleInfo>(() => this.api.roles.get(this.id()), this.destroyRef);
  protected readonly permissions = new Loader<PermissionInfo[]>(() => {
    const appId = this.role.value()?.applicationId;
    return appId ? this.api.permissions.list(appId) : of([]);
  }, this.destroyRef);
  protected readonly app = new Loader<ApplicationInfo | null>(() => {
    const appId = this.role.value()?.applicationId;
    return appId ? this.api.applications.get(appId) : of(null);
  }, this.destroyRef);
  protected readonly assignments = new Loader<RoleAssignment[]>(() => this.api.roleAssignments.list({ roleId: this.id() }), this.destroyRef);

  protected readonly busy = signal(false);
  protected readonly formErrors = signal<FormProblem | null>(null);
  protected readonly assignError = signal<string | null>(null);
  protected readonly checked = signal<ReadonlySet<string>>(new Set());
  protected readonly permsDirty = computed(() => {
    const original = new Set((this.role.value()?.permissions ?? []).map(p => p.id));
    const now = this.checked();
    return original.size !== now.size || [...now].some(id => !original.has(id));
  });

  private readonly fb = inject(NonNullableFormBuilder);
  protected readonly form = this.fb.group({
    name: ['', [Validators.required, Validators.maxLength(200)]],
    description: [''],
    status: this.fb.control<Status>('Active'),
  });

  protected readonly asgCols: Column<RoleAssignment>[] = [
    { id: 'p', label: 'Principal', sort: a => a.principalName }, { id: 't', label: 'Type', sort: a => a.principalType },
    { id: 's', label: 'Source', sort: a => a.source }, { id: 'g', label: 'Granted', sort: a => a.grantedAt }, { id: 'x', label: 'Actions', srOnly: true },
  ];

  constructor() {
    effect(() => { this.id(); this.role.load(); this.assignments.load(); });
    let lastApp: string | undefined;
    effect(() => {
      const r = this.role.value();
      if (!r) return;
      this.form.reset({ name: r.name, description: r.description ?? '', status: r.status });
      this.checked.set(new Set(r.permissions.map(p => p.id)));
      if (r.applicationId !== lastApp) { lastApp = r.applicationId; this.permissions.load(); this.app.load(); }
    });
    effect(() => { if (!this.session.canWrite()) this.form.disable({ emitEvent: false }); });
  }

  protected save(r: RoleInfo): void {
    this.formErrors.set(null);
    if (this.form.invalid) { revealErrors(this.form, this.host.nativeElement); return; }
    const v = this.form.getRawValue();
    this.busy.set(true);
    this.api.roles.update(r.id, { name: v.name.trim(), description: opt(v.description), status: v.status }).subscribe({
      next: updated => { this.busy.set(false); this.role.set(updated); this.toast.success('S5001', 'Role saved.'); },
      error: (e: unknown) => { this.busy.set(false); this.formErrors.set(handleSaveError(this.form, toApiError(e), this.host.nativeElement)); },
    });
  }

  protected savePerms(r: RoleInfo): void {
    this.busy.set(true);
    this.api.roles.setPermissions(r.id, [...this.checked()]).subscribe({
      next: updated => { this.busy.set(false); this.role.set(updated); this.toast.success('S5001', 'Permissions saved.'); },
      error: (e: unknown) => { this.busy.set(false); this.toast.error(e); },
    });
  }

  protected assign(r: RoleInfo, p: PrincipalResult): void {
    this.assignError.set(null);
    if ((this.assignments.value() ?? []).some(a => a.principalId === p.id)) { this.assignError.set(`${p.name} already has this role.`); return; }
    this.api.roleAssignments.create({ roleId: r.id, principalType: p.type, principalId: p.id }).subscribe({
      next: () => { this.toast.success('S5002', `${r.name} assigned to ${p.name}.`); this.assignments.load(); },
      error: (e: unknown) => this.assignError.set(errorLine(e)),
    });
  }

  protected async unassign(a: RoleAssignment): Promise<void> {
    if (!(await this.confirm.confirm({
      title: `Remove ${a.principalName}?`, message: `${a.principalName} loses the ${a.roleName} role. Tokens issued afterwards will not include it.`,
      confirmLabel: 'Remove assignment', danger: true,
    }))) return;
    this.api.roleAssignments.delete(a.id).subscribe({
      next: () => { this.toast.success('S5003', 'Assignment removed.'); this.assignments.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  protected async remove(r: RoleInfo): Promise<void> {
    if (!(await this.confirm.confirm({
      title: `Delete role ${r.name}?`, message: `The role and its ${r.assignmentCount} assignment(s) are permanently deleted. This cannot be undone.`,
      confirmLabel: 'Delete role', danger: true, requireText: r.name,
    }))) return;
    this.api.roles.delete(r.id).subscribe({
      next: () => { this.toast.success('S5003', 'Role deleted.'); void this.router.navigate(['/roles'], { queryParams: { applicationId: r.applicationId } }); },
      error: (e: unknown) => this.toast.error(e),
    });
  }
}
