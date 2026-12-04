import { ChangeDetectionStrategy, Component, DestroyRef, ElementRef, computed, effect, inject, input, signal } from '@angular/core';
import { NonNullableFormBuilder, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { map } from 'rxjs';
import { ApiService, LOOKUP_PAGE_SIZE } from '../../core/api.service';
import { toApiError } from '../../core/api-error';
import { FormProblem, handleSaveError, opt, revealErrors } from '../../core/forms';
import { Loader } from '../../core/loader';
import { ApplicationInfo, ClientDetail, PermissionInfo, RoleInfo, SamlSpDetail, ScopeInfo } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { ConfirmService, ToastService } from '../../core/ui.services';
import { Column, SHARED, TabDef } from '../../shared';
import { ApplicationActions } from './application-actions';


@Component({
  selector: 'app-application-detail',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  providers: [ApplicationActions],
  template: `
    <app-async [state]="app.state()" [error]="app.error()" [hasValue]="!!app.value()" what="application" (retry)="app.load()">
      @if (app.value(); as a) {
        <app-page-header [title]="a.name" [description]="a.description" backLink="/applications" backLabel="Applications">
          <span meta class="btn-row mt-2"><app-status [value]="a.status" /><span class="badge">{{ a.kind }}</span>
            @if (a.qrLoginEnabled) { <span class="badge badge-info">QR login enabled</span> }</span>
          @if (session.canWrite()) {
            <a class="btn" [routerLink]="['/applications', a.id, 'edit']"><app-icon name="edit" />Edit</a>
            <button type="button" class="btn" (click)="actions.toggle(a, reloadApp)"><app-icon name="power" />{{ a.status === 'Active' ? 'Disable' : 'Enable' }}</button>
            <button type="button" class="btn btn-danger" (click)="actions.remove(a, afterDelete)"><app-icon name="trash" />Delete</button>
          }
        </app-page-header>

        <section class="card" aria-labelledby="summary-h">
          <h2 id="summary-h" class="sr-only">Summary</h2>
          <dl class="kv">
            <dt>Application ID</dt><dd><app-copy-field [value]="a.id" label="application ID" /></dd>
            <dt>Owner</dt><dd>{{ a.owner || '-' }}</dd>
            <dt>Audience</dt><dd>@if (a.audience) { <app-copy-field [value]="a.audience" label="audience" /> } @else { - }</dd>
            <dt>Created</dt><dd [title]="a.createdAt | isoUtc">{{ a.createdAt | dateTime }}</dd>
            <dt>Updated</dt><dd [title]="a.updatedAt | isoUtc">{{ a.updatedAt | dateTime }}</dd>
            @if (a.kind === 'Api') {
              <dt>Access token encryption</dt>
              <dd>@if (a.accessTokenEncryptionEnabled) {
                  <app-status value="Active" label="Encrypted (JWE)" />
                  @if (a.accessTokenEncryptionKeyInfo; as k) { <span class="small"> RSA {{ k.keySize }} bits</span>
                    <app-copy-field [value]="k.thumbprint" label="encryption key thumbprint" /> }
                  <div class="small muted">Encrypted access tokens cannot be used at the userinfo endpoint.</div>
                } @else {
                  <span>Off</span>
                  @if (session.canWrite()) { <a class="small ml-2" [routerLink]="['/applications', a.id, 'edit']">Enable</a> }
                }</dd>
            }
          </dl>
        </section>

        <section class="card">
          <app-tabs label="Application components" prefix="app" [tabs]="tabs()" [selected]="tab()" (selectedChange)="tab.set($event)" />

          @switch (tab()) {
            @case ('clients') {
              <div role="tabpanel" id="app-panel-clients" aria-labelledby="app-tab-clients">
                <div class="toolbar"><span class="muted">OIDC / OAuth 2.0 clients that belong to this application.</span>
                  @if (session.canWrite()) { <a class="btn btn-sm btn-primary push-right" routerLink="/clients/new" [queryParams]="{ applicationId: a.id }"><app-icon name="plus" />Add client</a> }</div>
                <app-data-table caption="Clients" [columns]="clientCols" [state]="clients.state()" [error]="clients.error()" (retry)="clients.load()"
                  emptyTitle="No clients" emptyText="Add an OIDC/OAuth client so this application can sign users in or call APIs.">
                  <ng-template [appRows]="clients.value() ?? []" let-c>
                    <td><a [routerLink]="['/clients', c.id]">{{ c.displayName }}</a></td>
                    <td><app-copy-field [value]="c.clientId" label="client ID" /></td>
                    <td>{{ c.clientType }}</td>
                    <td><app-status [value]="c.status" /></td>
                  </ng-template>
                </app-data-table>
              </div>
            }
            @case ('saml') {
              <div role="tabpanel" id="app-panel-saml" aria-labelledby="app-tab-saml">
                <div class="toolbar"><span class="muted">SAML 2.0 service providers that belong to this application.</span>
                  @if (session.canWrite()) { <a class="btn btn-sm btn-primary push-right" routerLink="/saml/new" [queryParams]="{ applicationId: a.id }"><app-icon name="plus" />Add SAML SP</a> }</div>
                <app-data-table caption="SAML service providers" [columns]="samlCols" [state]="saml.state()" [error]="saml.error()" (retry)="saml.load()"
                  emptyTitle="No SAML service providers">
                  <ng-template [appRows]="saml.value() ?? []" let-s>
                    <td><a [routerLink]="['/saml', s.id]">{{ s.displayName }}</a></td>
                    <td><app-copy-field [value]="s.entityId" label="entity ID" /></td>
                    <td><app-status [value]="s.status" /></td>
                  </ng-template>
                </app-data-table>
              </div>
            }
            @case ('roles') {
              <div role="tabpanel" id="app-panel-roles" aria-labelledby="app-tab-roles">
                <div class="toolbar"><span class="muted">Roles group permissions and are assigned to users or service principals.</span>
                  <a class="btn btn-sm push-right" routerLink="/roles" [queryParams]="{ applicationId: a.id }">Manage roles</a></div>
                <app-data-table caption="Roles" [columns]="roleCols" [state]="roles.state()" [error]="roles.error()" (retry)="roles.load()" emptyTitle="No roles">
                  <ng-template [appRows]="roles.value() ?? []" let-r>
                    <td><a [routerLink]="['/roles', r.id]">{{ r.name }}</a></td>
                    <td><app-status [value]="r.status" /></td>
                    <td class="num">{{ r.permissions.length }}</td>
                    <td class="num">{{ r.assignmentCount }}</td>
                  </ng-template>
                </app-data-table>
              </div>
            }
            @case ('permissions') {
              <div role="tabpanel" id="app-panel-permissions" aria-labelledby="app-tab-permissions">
                @if (session.canWrite()) {
                  <form class="inline-form" [formGroup]="permForm" (ngSubmit)="addPermission(a.id)" novalidate aria-label="Add permission">
                    <app-field label="Permission name" [required]="true" hint="e.g. invoices.read">
                      <input appControl class="input" formControlName="name" autocomplete="off" spellcheck="false" />
                    </app-field>
                    <app-field label="Description" [optional]="true"><input appControl class="input" formControlName="description" /></app-field>
                    <button type="submit" class="btn" [disabled]="busy()"><app-icon name="plus" />Add permission</button>
                  </form>
                  <app-form-errors [problem]="permErrors()" />
                }
                <app-data-table caption="Permissions" [columns]="permCols" [state]="permissions.state()" [error]="permissions.error()" (retry)="permissions.load()"
                  emptyTitle="No permissions" emptyText="Permissions are application-specific capabilities that roles grant.">
                  <ng-template [appRows]="permissions.value() ?? []" let-p>
                    <td class="mono">{{ p.name }}</td>
                    <td>{{ p.description || '-' }}</td>
                    <td class="row-actions">@if (session.canWrite()) {
                      <button type="button" class="btn btn-sm btn-ghost text-error" (click)="deletePermission(p)"><app-icon name="trash" [size]="16" /><span class="sr-only">Delete permission {{ p.name }}</span></button>
                    }</td>
                  </ng-template>
                </app-data-table>
              </div>
            }
            @case ('scopes') {
              <div role="tabpanel" id="app-panel-scopes" aria-labelledby="app-tab-scopes">
                <p class="muted">Resource scopes owned by this application. Clients and API keys can be granted these scopes.</p>
                @if (session.canWrite()) {
                  <form class="inline-form" [formGroup]="scopeForm" (ngSubmit)="addScope(a.id)" novalidate aria-label="Add scope">
                    <app-field label="Scope name" [required]="true" hint="e.g. orders.read or api://orders/read">
                      <input appControl class="input" formControlName="name" autocomplete="off" spellcheck="false" />
                    </app-field>
                    <app-field label="Description" [optional]="true"><input appControl class="input" formControlName="description" /></app-field>
                    <button type="submit" class="btn" [disabled]="busy()"><app-icon name="plus" />Add scope</button>
                  </form>
                  <app-form-errors [problem]="scopeErrors()" />
                }
                <app-data-table caption="Scopes" [columns]="scopeCols" [state]="scopes.state()" [error]="scopes.error()" (retry)="scopes.load()" emptyTitle="No scopes">
                  <ng-template [appRows]="appScopes()" let-s>
                    <td class="mono">{{ s.name }}</td>
                    <td>{{ s.description || '-' }}</td>
                    <td class="row-actions">@if (session.canWrite()) {
                      <button type="button" class="btn btn-sm btn-ghost text-error" (click)="deleteScope(s)"><app-icon name="trash" [size]="16" /><span class="sr-only">Delete scope {{ s.name }}</span></button>
                    }</td>
                  </ng-template>
                </app-data-table>
              </div>
            }
          }
        </section>
      }
    </app-async>`,
})
export class ApplicationDetailPage {
  private readonly api = inject(ApiService);
  private readonly router = inject(Router);
  private readonly toast = inject(ToastService);
  private readonly confirm = inject(ConfirmService);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly fb = inject(NonNullableFormBuilder);
  protected readonly session = inject(SessionService);
  protected readonly actions = inject(ApplicationActions);
  readonly id = input.required<string>();
  protected readonly tab = signal<string>('clients');
  protected readonly busy = signal(false);
  protected readonly permErrors = signal<FormProblem | null>(null);
  protected readonly scopeErrors = signal<FormProblem | null>(null);

  private readonly destroyRef = inject(DestroyRef);
  protected readonly app = new Loader<ApplicationInfo>(() => this.api.applications.get(this.id()), this.destroyRef);
  protected readonly clients = new Loader<ClientDetail[]>(
    () => this.api.clients.list({ applicationId: this.id(), pageSize: LOOKUP_PAGE_SIZE }).pipe(map(p => p.items)), this.destroyRef);
  // The contract lists no applicationId filter for SAML SPs; send it anyway and filter client-side to be safe.
  protected readonly saml = new Loader<SamlSpDetail[]>(
    () => this.api.saml.list({ applicationId: this.id(), pageSize: LOOKUP_PAGE_SIZE }).pipe(map(p => p.items.filter(s => s.applicationId === this.id()))), this.destroyRef);
  protected readonly roles = new Loader<RoleInfo[]>(() => this.api.roles.list(this.id()), this.destroyRef);
  protected readonly permissions = new Loader<PermissionInfo[]>(() => this.api.permissions.list(this.id()), this.destroyRef);
  protected readonly scopes = new Loader<ScopeInfo[]>(() => this.api.scopes.list(), this.destroyRef);
  protected readonly appScopes = computed(() => (this.scopes.value() ?? []).filter(s => s.applicationId === this.id()));

  protected readonly tabs = computed<TabDef[]>(() => [
    { id: 'clients', label: 'Clients', count: this.clients.value()?.length ?? null },
    { id: 'saml', label: 'SAML SPs', count: this.saml.value()?.length ?? null },
    { id: 'roles', label: 'Roles', count: this.roles.value()?.length ?? null },
    { id: 'permissions', label: 'Permissions', count: this.permissions.value()?.length ?? null },
    { id: 'scopes', label: 'Scopes', count: this.scopes.value() ? this.appScopes().length : null },
  ]);

  protected readonly permForm = this.fb.group({ name: ['', [Validators.required, Validators.maxLength(200)]], description: [''] });
  protected readonly scopeForm = this.fb.group({ name: ['', [Validators.required, Validators.pattern(/^\S+$/), Validators.maxLength(200)]], description: [''] });

  protected readonly clientCols: Column<ClientDetail>[] = [{ id: 'n', label: 'Name' }, { id: 'cid', label: 'Client ID' }, { id: 't', label: 'Type' }, { id: 's', label: 'Status' }];
  protected readonly samlCols: Column<SamlSpDetail>[] = [{ id: 'n', label: 'Name' }, { id: 'e', label: 'Entity ID' }, { id: 's', label: 'Status' }];
  protected readonly roleCols: Column<RoleInfo>[] = [{ id: 'n', label: 'Role' }, { id: 's', label: 'Status' }, { id: 'p', label: 'Permissions', numeric: true }, { id: 'a', label: 'Assignments', numeric: true }];
  protected readonly permCols: Column<PermissionInfo>[] = [{ id: 'n', label: 'Permission' }, { id: 'd', label: 'Description' }, { id: 'x', label: 'Actions', srOnly: true }];
  protected readonly scopeCols: Column<ScopeInfo>[] = [{ id: 'n', label: 'Scope' }, { id: 'd', label: 'Description' }, { id: 'x', label: 'Actions', srOnly: true }];

  protected readonly reloadApp = (): void => this.app.load();
  protected readonly afterDelete = (): void => { void this.router.navigate(['/applications']); };

  constructor() {
    effect(() => {
      this.id();
      for (const l of [this.app, this.clients, this.saml, this.roles, this.permissions, this.scopes]) l.load();
    });
  }

  protected addPermission(applicationId: string): void {
    this.permErrors.set(null);
    if (this.permForm.invalid) { revealErrors(this.permForm, this.host.nativeElement); return; }
    const v = this.permForm.getRawValue();
    this.busy.set(true);
    this.api.permissions.create({ applicationId, name: v.name.trim(), description: opt(v.description) }).subscribe({
      next: p => { this.busy.set(false); this.permForm.reset(); this.toast.success('S5002', `Permission ${p.name} added.`); this.permissions.load(); },
      error: (e: unknown) => { this.busy.set(false); this.permErrors.set(handleSaveError(this.permForm, toApiError(e), this.host.nativeElement)); },
    });
  }

  protected async deletePermission(p: PermissionInfo): Promise<void> {
    const ok = await this.confirm.confirm({
      title: `Delete permission ${p.name}?`, message: 'Roles that grant this permission lose it immediately; tokens issued afterwards will not contain it.',
      confirmLabel: 'Delete permission', danger: true,
    });
    if (!ok) return;
    this.api.permissions.delete(p.id).subscribe({
      next: () => { this.toast.success('S5003', `Permission ${p.name} deleted.`); this.permissions.load(); this.roles.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  protected addScope(applicationId: string): void {
    this.scopeErrors.set(null);
    if (this.scopeForm.invalid) { revealErrors(this.scopeForm, this.host.nativeElement); return; }
    const v = this.scopeForm.getRawValue();
    this.busy.set(true);
    this.api.scopes.create({ applicationId, name: v.name.trim(), description: opt(v.description), kind: 'Resource' }).subscribe({
      next: s => { this.busy.set(false); this.scopeForm.reset(); this.toast.success('S5002', `Scope ${s.name} added.`); this.scopes.load(); },
      error: (e: unknown) => { this.busy.set(false); this.scopeErrors.set(handleSaveError(this.scopeForm, toApiError(e), this.host.nativeElement)); },
    });
  }

  protected async deleteScope(s: ScopeInfo): Promise<void> {
    const ok = await this.confirm.confirm({
      title: `Delete scope ${s.name}?`, message: 'Clients and API keys that were granted this scope can no longer request it.',
      confirmLabel: 'Delete scope', danger: true,
    });
    if (!ok) return;
    this.api.scopes.delete(s.id).subscribe({
      next: () => { this.toast.success('S5003', `Scope ${s.name} deleted.`); this.scopes.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }
}
