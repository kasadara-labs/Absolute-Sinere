import { ChangeDetectionStrategy, Component, DestroyRef, computed, effect, inject, input, signal, viewChild } from '@angular/core';
import { ApiService } from '../../core/api.service';
import { errorLine, toApiError } from '../../core/api-error';
import { Loader } from '../../core/loader';
import { ExternalIdentity, LinkDelivery, LinkIssued, RoleAssignment, RoleInfo, USER_TYPE_LABELS, UserDetail, UserType } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { ConfirmService, ToastService } from '../../core/ui.services';
import type { SuccessCode } from '../../core/messages.service';
import { Column, SHARED } from '../../shared';
import { RolePicker } from '../../shared/pickers';
import { UserPermissions } from './user-permissions';

@Component({
  selector: 'app-user-detail',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED, RolePicker, UserPermissions],
  template: `
    <app-async [state]="user.state()" [error]="user.error()" [hasValue]="!!user.value()" what="user" (retry)="user.load()">
      @if (user.value(); as u) {
        <app-page-header [title]="displayName()" [backLink]="u.userType === 'IdpUser' ? '/users/idp' : '/users/app'" [backLabel]="u.userType === 'IdpUser' ? 'IdP users' : 'App users'">
          <span meta class="btn-row mt-2"><app-status [value]="u.status" /><span class="badge badge-info">{{ typeLabel(u.userType) }}</span><span class="badge">{{ u.source }}</span>@if (u.isLocal) { <span class="badge">Local account</span> }@if (u.lockedAt) { <span class="badge badge-error">Locked</span> }</span>
          @if (session.canWrite()) {
            @if (u.isLocal) { <button type="button" class="btn" (click)="openProfile(u)"><app-icon name="edit" />Edit profile</button> }
            <button type="button" class="btn" (click)="changeType(u)"><app-icon name="users" />Change user type</button>
            <button type="button" class="btn" (click)="revokeSessions(u)" [disabled]="!u.activeSessions"><app-icon name="logout" />Revoke all sessions</button>
            <button type="button" class="btn" [class.btn-danger]="u.status === 'Active'" (click)="toggle(u)"><app-icon name="power" />{{ u.status === 'Active' ? 'Disable user' : 'Enable user' }}</button>
          }
        </app-page-header>

        <div class="grid-2">
          <section class="card" aria-labelledby="profile-h">
            <h2 id="profile-h">Profile</h2>
            <dl class="kv">
              <dt>User ID</dt><dd><app-copy-field [value]="u.id" label="user ID" /></dd>
              <dt>User type</dt><dd>{{ typeLabel(u.userType) }} <span class="small muted">- {{ u.userType === 'IdpUser' ? 'administers or operates the identity platform' : 'signs in to applications' }}</span></dd>
              <dt>Username</dt><dd>{{ u.username || '-' }}</dd>
              <dt>Email</dt><dd>{{ u.email || '-' }}@if (u.email && u.emailVerified) { <span class="badge badge-success">Verified</span> }</dd>
              @if (u.givenName || u.familyName) { <dt>Name</dt><dd>{{ u.givenName }} {{ u.familyName }}</dd> }
              <dt>Source</dt><dd>{{ u.source }}</dd>
              <dt>Created</dt><dd [title]="u.createdAt | isoUtc">{{ u.createdAt | dateTime }}@if (u.createdBy) { <div class="small muted">by {{ u.createdBy }}</div> }</dd>
              <dt>Last sign-in</dt><dd [title]="u.lastLoginAt | isoUtc">{{ u.lastLoginAt | dateTime: 'Never' }}</dd>
            </dl>
          </section>
          <section class="card" aria-labelledby="sec-h">
            <h2 id="sec-h">Sign-in and security</h2>
            <dl class="kv">
              <dt>Account lock</dt>
              <dd>@if (u.lockedAt) { <span class="badge badge-error">Locked</span> since {{ u.lockedAt | dateTime }}@if (u.lockReason) { <div class="small muted">Reason: {{ u.lockReason }}</div> } }
                @else if (u.lockoutEnd) { <span class="badge badge-warning">Temporarily locked</span> until {{ u.lockoutEnd | dateTime }} <span class="small muted">(failed sign-ins)</span> }
                @else { Not locked }</dd>
              @if (u.isLocal) {
                <dt>Password</dt>
                <dd>@if (u.hasPassword) { Set@if (u.passwordChangedAt) { <span class="small muted"> - changed {{ u.passwordChangedAt | relTime }}</span> }
                      @if (u.mustChangePassword) { <div><span class="badge badge-warning">Must change at next sign-in</span></div> } }
                    @else if (u.pendingInviteExpiresAt) { Not set - invite pending until {{ u.pendingInviteExpiresAt | dateTime }} }
                    @else { Not set - send an invite }</dd>
              } @else {
                <dt>Password</dt><dd class="muted">Managed by {{ u.source }}</dd>
              }
              <dt>Sessions</dt><dd><span class="num">{{ u.activeSessions }}</span> active
                <a class="small" routerLink="/sessions" [queryParams]="{ userId: u.id }">View</a> | <a class="small" routerLink="/audit" [queryParams]="{ q: u.id }">Audit events</a></dd>
            </dl>
            @if (session.canWrite()) {
              <div class="btn-row">
                @if (u.isLocal && !u.hasPassword) {
                  @if (canEmail(u)) { <button type="button" class="btn btn-sm" (click)="invite(u, 'email')"><app-icon name="message" />Email invite</button> }
                  <button type="button" class="btn btn-sm" (click)="invite(u, 'link')"><app-icon name="message" />{{ u.pendingInviteExpiresAt ? 'New invite link' : 'Invite link' }}</button>
                }
                @if (u.isLocal && u.hasPassword) {
                  @if (canEmail(u)) { <button type="button" class="btn btn-sm" (click)="resetLink(u, 'email')"><app-icon name="message" />Email reset link</button> }
                  <button type="button" class="btn btn-sm" (click)="resetLink(u, 'link')"><app-icon name="key" />Reset link</button>
                }
                @if (u.isLocal) { <button type="button" class="btn btn-sm" (click)="tempOpen.set(true)">Set temporary password</button> }
                @if (u.lockedAt || u.lockoutEnd) { <button type="button" class="btn btn-sm" (click)="unlock(u)"><app-icon name="lock" />Unlock</button> }
                @else { <button type="button" class="btn btn-sm btn-danger" (click)="lockOpen.set(true)"><app-icon name="lock" />Lock account</button> }
              </div>
            }
          </section>
        </div>

        <section class="card" aria-labelledby="ext-h">
          <h2 id="ext-h">External identities</h2>
          <app-data-table caption="External identities" [columns]="extCols" state="ready" emptyTitle="No linked external identities"
            emptyText="This user has not signed in through an external identity provider.">
            <ng-template [appRows]="extRows()" let-x>
              <td>{{ x.providerName }}</td>
              <td class="mono small truncate" [title]="x.issuer">{{ x.issuer }}</td>
              <td><app-copy-field [value]="x.subject" label="subject" /></td>
              <td>{{ x.email || '-' }}</td>
              <td [title]="x.linkedAt | isoUtc">{{ x.linkedAt | dateTime }}</td>
              <td [title]="x.lastLoginAt | isoUtc">{{ x.lastLoginAt | relTime: 'Never' }}</td>
            </ng-template>
          </app-data-table>
        </section>

        <section class="card" aria-labelledby="roles-h">
          <h2 id="roles-h">Role assignments</h2>
          @if (session.canWrite()) {
            <form class="mapping-form" (submit)="$event.preventDefault(); addRole(u)" aria-label="Assign role">
              <app-role-picker [resetToken]="reset()" [allowPlatform]="u.userType === 'IdpUser'" (roleChange)="role.set($event)" />
              @if (u.userType !== 'IdpUser') { <p class="hint">Platform roles (platform.admin, platform.auditor) can only be assigned to IdP users.</p> }
              @if (roleError(); as e) { <p class="error-text" role="alert"><app-icon name="alert" [size]="14" /> {{ e }}</p> }
              <button type="submit" class="btn" [disabled]="busy()"><app-icon name="plus" />Assign role</button>
            </form>
          }
          <app-data-table caption="Role assignments" [columns]="roleCols" state="ready" emptyTitle="No roles assigned">
            <ng-template [appRows]="u.roles" let-r>
              <td><a [routerLink]="['/roles', r.roleId]">{{ r.roleName }}</a></td>
              <td><a [routerLink]="['/applications', r.applicationId]">{{ r.applicationName }}</a></td>
              <td>{{ r.source }}</td>
              <td [title]="r.grantedAt | isoUtc">{{ r.grantedAt | dateTime }}@if (r.grantedBy) { <div class="small muted">by {{ r.grantedBy }}</div> }</td>
              <td class="row-actions">@if (session.canWrite()) {
                <button type="button" class="btn btn-sm" (click)="removeRole(r)">Remove<span class="sr-only"> role {{ r.roleName }}</span></button>
              }</td>
            </ng-template>
          </app-data-table>
        </section>

        <app-user-permissions [userId]="u.id" />

        <app-drawer title="Lock account" [open]="lockOpen()" (closed)="lockOpen.set(false)">
          <form (submit)="$event.preventDefault(); lock(u, lockReason.value)" class="drawer-body">
            <p>{{ displayName() }} is signed out everywhere, refresh tokens are revoked, and every sign-in method (password, organisation sign-in, QR) is refused until you unlock the account.</p>
            <div class="field"><label for="lock-reason">Reason <span class="muted">(optional, audited)</span></label>
              <input #lockReason id="lock-reason" class="input" maxlength="400" /></div>
            <div class="btn-row"><button type="submit" class="btn btn-danger" [disabled]="busy()">Lock account</button>
              <button type="button" class="btn btn-ghost" (click)="lockOpen.set(false)">Cancel</button></div>
          </form>
        </app-drawer>

        <app-drawer title="Set temporary password" [open]="tempOpen()" (closed)="tempOpen.set(false); tempError.set(null)">
          <form (submit)="$event.preventDefault(); setTemp(u, tempPw.value); tempPw.value = ''" class="drawer-body">
            <p>The user must replace it at the next sign-in. Their sessions are signed out and any unused invite or reset link stops working.
              Prefer a reset link: then you never know the password.</p>
            <div class="field"><label for="temp-pw">Temporary password</label>
              <input #tempPw id="temp-pw" class="input mono" type="password" autocomplete="new-password" minlength="12" />
              <span class="hint">At least 12 characters; must not contain the username or name.</span>
              @if (tempError(); as e) { <span class="error-text" role="alert">{{ e }}</span> }</div>
            <div class="btn-row"><button type="submit" class="btn btn-primary" [disabled]="busy()">Set password</button>
              <button type="button" class="btn btn-ghost" (click)="tempOpen.set(false)">Cancel</button></div>
          </form>
        </app-drawer>

        <app-drawer title="Edit profile" [open]="profileOpen()" (closed)="profileOpen.set(false); profileError.set(null)">
          <form (submit)="$event.preventDefault(); saveProfile(u, pUser.value, pEmail.value, pName.value, pGiven.value, pFamily.value)" class="drawer-body">
            <div class="field"><label for="p-user">Username</label><input #pUser id="p-user" class="input" [value]="u.username ?? ''" spellcheck="false" /></div>
            <div class="field"><label for="p-email">Email</label><input #pEmail id="p-email" class="input" type="email" [value]="u.email ?? ''" />
              <span class="hint">Changing the email clears its verified status.</span></div>
            <div class="field"><label for="p-name">Display name</label><input #pName id="p-name" class="input" [value]="u.displayName ?? ''" /></div>
            <div class="field"><label for="p-given">Given name</label><input #pGiven id="p-given" class="input" [value]="u.givenName ?? ''" /></div>
            <div class="field"><label for="p-family">Family name</label><input #pFamily id="p-family" class="input" [value]="u.familyName ?? ''" /></div>
            @if (profileError(); as e) { <p class="error-text" role="alert">{{ e }}</p> }
            <div class="btn-row"><button type="submit" class="btn btn-primary" [disabled]="busy()">Save</button>
              <button type="button" class="btn btn-ghost" (click)="profileOpen.set(false)">Cancel</button></div>
          </form>
        </app-drawer>

        <app-drawer [title]="link()?.title ?? 'Link'" [open]="!!link()" (closed)="link.set(null)">
          @if (link(); as l) {
            <div class="drawer-body">
              <div class="alert alert-warning" role="alert"><app-icon name="alert" /><div><strong>Link is a secret (W5004)</strong>
                Anyone with this link can set the password. Send it over a trusted channel. It works once and expires {{ l.expiresAt | dateTime }}. It is not shown again.</div></div>
              <app-copy-field [value]="l.url ?? ''" label="link" />
              <div class="btn-row mt-3"><button type="button" class="btn btn-primary" (click)="link.set(null)">Done</button></div>
            </div>
          }
        </app-drawer>
      }
    </app-async>`,
})
export class UserDetailPage {
  private readonly api = inject(ApiService);
  private readonly toast = inject(ToastService);
  private readonly confirm = inject(ConfirmService);
  protected readonly session = inject(SessionService);
  readonly id = input.required<string>();

  protected readonly user = new Loader<UserDetail>(() => this.api.users.get(this.id()), inject(DestroyRef));
  protected readonly displayName = computed(() => {
    const u = this.user.value();
    return u ? (u.displayName || u.username || u.email || u.id) : 'User';
  });
  protected readonly extRows = computed(() => (this.user.value()?.externalIdentities ?? []).map((x: ExternalIdentity) => ({ ...x, id: `${x.issuer}|${x.subject}` })));
  protected readonly role = signal<RoleInfo | null>(null);
  protected readonly reset = signal(0);
  protected readonly busy = signal(false);
  protected readonly roleError = signal<string | null>(null);
  protected readonly lockOpen = signal(false);
  protected readonly tempOpen = signal(false);
  protected readonly tempError = signal<string | null>(null);
  protected readonly profileOpen = signal(false);
  protected readonly profileError = signal<string | null>(null);
  protected readonly link = signal<(LinkIssued & { title: string }) | null>(null);
  private readonly permissions = viewChild(UserPermissions);

  /** A one-time link on screen, or unsaved permission exceptions, would be lost by leaving. */
  hasUnsavedChanges(): boolean { return !!this.link() || (this.permissions()?.hasUnsavedChanges() ?? false); }

  protected readonly extCols: Column<ExternalIdentity & { id: string }>[] = [
    { id: 'p', label: 'Provider' }, { id: 'i', label: 'Issuer' }, { id: 's', label: 'Subject' }, { id: 'e', label: 'Email' }, { id: 'l', label: 'Linked' }, { id: 'last', label: 'Last sign-in' },
  ];
  protected readonly roleCols: Column<RoleAssignment>[] = [
    { id: 'role', label: 'Role', sort: r => r.roleName }, { id: 'app', label: 'Application', sort: r => r.applicationName },
    { id: 'source', label: 'Source', sort: r => r.source }, { id: 'granted', label: 'Granted', sort: r => r.grantedAt }, { id: 'x', label: 'Actions', srOnly: true },
  ];

  protected typeLabel(t: UserType | undefined): string { return t ? USER_TYPE_LABELS[t] : 'Unknown'; }

  protected async changeType(u: UserDetail): Promise<void> {
    const target: UserType = u.userType === 'IdpUser' ? 'AppUser' : 'IdpUser';
    const ok = await this.confirm.confirm(target === 'AppUser'
      ? {
          title: `Change ${this.displayName()} to an app user?`,
          message: `App users sign in to applications only. All platform role assignments (platform.admin, platform.auditor) are removed and the user loses access to this admin portal. Application roles are kept. The last active administrator cannot be converted.`,
          confirmLabel: 'Change to app user', danger: true,
        }
      : {
          title: `Change ${this.displayName()} to an IdP user?`,
          message: 'IdP users administer or operate the identity platform. The change alone grants no access: assign platform.admin or platform.auditor afterwards to let them use this portal.',
          confirmLabel: 'Change to IdP user',
        });
    if (!ok) return;
    this.api.users.setType(u.id, target).subscribe({
      next: () => { this.toast.success('S5001', `User type changed to ${USER_TYPE_LABELS[target]}.`); this.user.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  constructor() { effect(() => { this.id(); this.user.load(); }); }

  protected async toggle(u: UserDetail): Promise<void> {
    const enable = u.status !== 'Active';
    if (!enable && !(await this.confirm.confirm({
      title: `Disable ${this.displayName()}?`, message: 'The user can no longer sign in. Use "Revoke all sessions" as well to end access they already have.',
      confirmLabel: 'Disable user', danger: true,
    }))) return;
    this.api.users.setEnabled(u.id, enable).subscribe({
      next: () => { this.toast.success(enable ? 'S5004' : 'S5005', `User ${enable ? 'enabled' : 'disabled'}.`); this.user.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  protected async revokeSessions(u: UserDetail): Promise<void> {
    if (!(await this.confirm.confirm({
      title: 'Revoke all sessions?', message: `${this.displayName()} will be signed out everywhere (${u.activeSessions} active session(s)) and must sign in again.`,
      confirmLabel: 'Revoke sessions', danger: true,
    }))) return;
    this.api.users.revokeSessions(u.id).subscribe({
      next: r => { this.toast.success('S5007', `${r.revoked} session(s) revoked.`); this.user.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  protected addRole(u: UserDetail): void {
    const role = this.role();
    if (!role) { this.roleError.set('Select an application and a role.'); return; }
    if (u.roles.some(r => r.roleId === role.id)) { this.roleError.set('The user already has this role.'); return; }
    this.roleError.set(null);
    this.busy.set(true);
    this.api.roleAssignments.create({ roleId: role.id, principalType: 'User', principalId: u.id }).subscribe({
      next: () => { this.busy.set(false); this.role.set(null); this.reset.update(n => n + 1); this.toast.success('S5002', `Role ${role.name} assigned.`); this.user.load(); },
      error: (e: unknown) => { this.busy.set(false); this.roleError.set(errorLine(e)); },
    });
  }

  protected openProfile(_u: UserDetail): void { this.profileError.set(null); this.profileOpen.set(true); }

  protected saveProfile(u: UserDetail, username: string, email: string, displayName: string, givenName: string, familyName: string): void {
    const t = (v: string): string | undefined => v.trim() || undefined;
    this.busy.set(true);
    this.api.users.update(u.id, { username: username.trim(), email: t(email), displayName: t(displayName), givenName: t(givenName), familyName: t(familyName) }).subscribe({
      next: () => { this.busy.set(false); this.profileOpen.set(false); this.toast.success('S5001', 'Profile saved.'); this.user.load(); },
      error: (e: unknown) => { this.busy.set(false); this.profileError.set(errorLine(e)); },
    });
  }

  /** Email delivery is offered when the server has email configured and the user has an address. */
  protected canEmail(u: UserDetail): boolean { return this.session.emailEnabled() && !!u.email; }

  protected async invite(u: UserDetail, delivery: LinkDelivery): Promise<void> {
    const email = delivery === 'email';
    if ((u.pendingInviteExpiresAt || email) && !(await this.confirm.confirm({
      title: email ? `Email an invite to ${u.email}?` : 'Create a new invite link?',
      message: (email ? 'The user gets a one-time link to choose a password. You will not see the link. ' : '')
        + (u.pendingInviteExpiresAt ? `The invite link ${this.displayName()} may already have stops working.` : ''),
      confirmLabel: email ? 'Email invite' : 'Create new link',
    }))) return;
    this.api.users.invite(u.id, delivery).subscribe({
      next: l => { this.showIssued(l, 'Invite link', 'S5013', 'Invite link created.'); this.user.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  private showIssued(l: LinkIssued, title: string, code: SuccessCode, text: string): void {
    if (l.emailed) { this.toast.success('S5019', 'Link emailed to the user. It is not shown to administrators.'); return; }
    this.link.set({ ...l, title });
    this.toast.success(code, text);
  }

  protected async resetLink(u: UserDetail, delivery: LinkDelivery): Promise<void> {
    const email = delivery === 'email';
    if (!(await this.confirm.confirm({
      title: email ? `Email a password reset link to ${u.email}?` : 'Create a password reset link?',
      message: `${this.displayName()} keeps the current password until the link is used. Using it signs the user out everywhere. Any earlier reset link stops working.`,
      confirmLabel: email ? 'Email reset link' : 'Create reset link',
    }))) return;
    this.api.users.resetLink(u.id, delivery).subscribe({
      next: l => this.showIssued(l, 'Password reset link', 'S5014', 'Reset link created.'),
      error: (e: unknown) => this.toast.error(e),
    });
  }

  protected setTemp(u: UserDetail, password: string): void {
    this.tempError.set(null);
    this.busy.set(true);
    this.api.users.setTemporaryPassword(u.id, password).subscribe({
      next: () => { this.busy.set(false); this.tempOpen.set(false); this.toast.success('S5001', 'Temporary password set. The user must change it at next sign-in.'); this.user.load(); },
      error: (e: unknown) => { this.busy.set(false); this.tempError.set(errorLine(e)); },
    });
  }

  protected lock(u: UserDetail, reason: string): void {
    this.busy.set(true);
    this.api.users.lock(u.id, reason.trim() || undefined).subscribe({
      next: () => { this.busy.set(false); this.lockOpen.set(false); this.toast.success('S5015', 'Account locked and signed out everywhere.'); this.user.load(); },
      error: (e: unknown) => { this.busy.set(false); this.lockOpen.set(false); this.toast.error(e); },
    });
  }

  protected async unlock(u: UserDetail): Promise<void> {
    if (!(await this.confirm.confirm({
      title: `Unlock ${this.displayName()}?`,
      message: `The account can sign in again.${u.lockReason ? ' It was locked for this reason: ' + u.lockReason : ''} Make sure the reason no longer applies.`,
      confirmLabel: 'Unlock',
    }))) return;
    this.api.users.unlock(u.id).subscribe({
      next: () => { this.toast.success('S5016', 'Account unlocked.'); this.user.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  protected async removeRole(r: RoleAssignment): Promise<void> {
    if (!(await this.confirm.confirm({
      title: `Remove ${r.roleName}?`, message: `${this.displayName()} loses this role in ${r.applicationName}. Tokens issued afterwards will not include it.`,
      confirmLabel: 'Remove role', danger: true,
    }))) return;
    this.api.roleAssignments.delete(r.id).subscribe({
      next: () => { this.toast.success('S5003', 'Role removed.'); this.user.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }
}
