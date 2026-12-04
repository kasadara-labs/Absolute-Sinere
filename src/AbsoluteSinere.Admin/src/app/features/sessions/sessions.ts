import { ChangeDetectionStrategy, Component, computed, inject } from '@angular/core';
import { ApiService } from '../../core/api.service';
import { toApiError } from '../../core/api-error';
import { pagedQuery } from '../../core/loader';
import { SessionInfo } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { ConfirmService, ToastService } from '../../core/ui.services';
import { Column, SHARED, TypeaheadOption } from '../../shared';
import { Observable, map } from 'rxjs';

@Component({
  selector: 'app-sessions',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <app-page-header title="Sessions" description="Browser sign-in sessions at the identity provider. Revoking a session signs the user out of it." />

    <div class="toolbar">
      <label class="check mb-0"><input type="checkbox" [checked]="activeOnly()" (change)="setActiveOnly($event)" /> Active sessions only</label>
      <app-typeahead ariaLabel="Filter by user" placeholder="All users - type a name, username or email" [search]="searchUsers" [minChars]="2"
        [value]="list.get('userId')" [selectedLabel]="userLabel()" emptyText="No users match" (valueChange)="list.setFilters({ userId: $event || null })" />
      @if (list.get('userId'); as uid) {
        <a class="btn btn-sm btn-ghost" [routerLink]="['/users', uid]">View user</a>
      }
    </div>

    <app-data-table caption="Sessions" [columns]="cols" [state]="list.list.state()" [error]="list.list.error()" [hasFilters]="!!list.get('userId')"
      [total]="list.list.value()?.total" [page]="list.page()" [pageSize]="list.list.value()?.pageSize ?? 25"
      emptyTitle="No sessions" [emptyText]="activeOnly() ? 'No one is currently signed in.' : 'No sessions recorded.'"
      (pageChange)="list.setPage($event)" (clearFilters)="list.clearFilters()" (retry)="list.reload()">
      <ng-template [appRows]="list.list.value()?.items ?? []" let-s>
        <td><a [routerLink]="['/users', s.userId]">{{ s.userName }}</a></td>
        <td [title]="s.createdAt | isoUtc">{{ s.createdAt | dateTime }}</td>
        <td [title]="s.lastSeenAt | isoUtc">{{ s.lastSeenAt | relTime }}</td>
        <td [title]="s.absoluteExpiresAt | isoUtc">{{ s.absoluteExpiresAt | dateTime }}</td>
        <td class="mono small">{{ s.amr }}</td>
        <td class="mono small">{{ s.ipAddress || '-' }}</td>
        <td class="small truncate ua" [title]="s.userAgent ?? ''">{{ s.userAgent || '-' }}</td>
        <td>@if (s.active) { <app-status value="Active" /> } @else if (s.revokedAt) { <app-status value="Revoked" /> } @else { <app-status value="Expired" /> }</td>
        <td class="row-actions">@if (session.canWrite() && s.active) {
          <button type="button" class="btn btn-sm" (click)="revoke(s)">Revoke<span class="sr-only"> session of {{ s.userName }}</span></button>
        }</td>
      </ng-template>
    </app-data-table>`,
})
export class SessionsPage {
  private readonly api = inject(ApiService);
  private readonly toast = inject(ToastService);
  private readonly confirm = inject(ConfirmService);
  protected readonly session = inject(SessionService);
  // activeOnly defaults to true; the URL carries activeOnly=false to show everything.
  protected readonly list = pagedQuery<SessionInfo>(['userId', 'activeOnly'], q =>
    this.api.sessions.list({ ...q, activeOnly: q['activeOnly'] === 'false' ? 'false' : 'true' }));
  protected readonly activeOnly = computed(() => this.list.params()['activeOnly'] !== 'false');
  /** Label for a user filter that arrived by URL (from the first matching row). */
  protected readonly userLabel = computed(() => this.list.get('userId') ? (this.list.list.value()?.items[0]?.userName ?? this.list.get('userId')) : undefined);
  protected readonly searchUsers = (q: string): Observable<TypeaheadOption[]> => this.api.users.list({ q, pageSize: 15 }).pipe(
    map(p => p.items.map(u => ({
      id: u.id, label: u.displayName || u.username || u.email || u.id,
      detail: [u.username, u.email, u.userType === 'IdpUser' ? 'IdP user' : 'App user'].filter(Boolean).join(' | '),
    }))));
  protected readonly cols: Column<SessionInfo>[] = [
    { id: 'user', label: 'User' }, { id: 'created', label: 'Signed in' }, { id: 'seen', label: 'Last seen' }, { id: 'exp', label: 'Absolute expiry' },
    { id: 'amr', label: 'Method' }, { id: 'ip', label: 'IP address' }, { id: 'ua', label: 'User agent' }, { id: 'state', label: 'State' }, { id: 'x', label: 'Actions', srOnly: true },
  ];

  protected setActiveOnly(e: Event): void {
    const on = e.target instanceof HTMLInputElement && e.target.checked;
    this.list.setFilters({ activeOnly: on ? null : 'false' });
  }

  protected async revoke(s: SessionInfo): Promise<void> {
    if (!(await this.confirm.confirm({
      title: `Revoke ${s.userName}'s session?`, message: 'The user is signed out of this browser session and must sign in again.',
      confirmLabel: 'Revoke session', danger: true,
    }))) return;
    this.api.sessions.revoke(s.id).subscribe({
      next: () => { this.toast.success('S5007', 'Session revoked.'); this.list.reload(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }
}
