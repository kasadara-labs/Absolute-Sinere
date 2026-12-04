import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { ApiService } from '../../core/api.service';
import { pagedQuery } from '../../core/loader';
import { ActivatedRoute } from '@angular/router';
import { UserSummary, UserType } from '../../core/models';
import { Column, SHARED } from '../../shared';
import { SessionService } from '../../core/session.service';

@Component({
  selector: 'app-user-list',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <app-page-header [title]="isIdp ? 'IdP users' : 'App users'"
      [description]="isIdp ? 'People who administer or operate the identity platform. Only IdP users can hold platform roles and open this portal.' : 'People who sign in to your applications through this identity provider.'">
      <a meta class="small" [routerLink]="isIdp ? '/users/app' : '/users/idp'">{{ isIdp ? 'Show app users' : 'Show IdP users' }}</a>
      @if (session.canWrite()) {
        <a class="btn btn-primary" routerLink="/users/new" [queryParams]="{ type: userType }"><app-icon name="plus" />New user</a>
        <a class="btn" routerLink="/users/import"><app-icon name="upload" />Import users</a>
      }
    </app-page-header>

    <form class="toolbar" role="search" [attr.aria-label]="isIdp ? 'Filter IdP users' : 'Filter app users'" (submit)="$event.preventDefault(); search(q.value, status.value)">
      <label class="sr-only" for="u-q">Search users</label>
      <input #q id="u-q" class="input" type="search" placeholder="Search by name, username or email" [value]="list.get('q')" />
      <label class="sr-only" for="u-status">Status</label>
      <select #status id="u-status" class="select" [value]="list.get('status')" (change)="search(q.value, status.value)">
        <option value="">All statuses</option><option value="Active">Active</option><option value="Disabled">Disabled</option>
      </select>
      <button type="submit" class="btn"><app-icon name="search" />Search</button>
      @if (list.hasFilters()) { <button type="button" class="btn btn-ghost" (click)="list.clearFilters()">Clear filters</button> }
    </form>

    <app-data-table [caption]="isIdp ? 'IdP users' : 'App users'" [columns]="cols" [state]="list.list.state()" [error]="list.list.error()" [hasFilters]="list.hasFilters()"
      [total]="list.list.value()?.total" [page]="list.page()" [pageSize]="list.list.value()?.pageSize ?? 25"
      [emptyTitle]="isIdp ? 'No IdP users' : 'No app users yet'"
      [emptyText]="isIdp ? 'Change a user to the IdP user type on the user page, or provision IdP users from an external identity provider.' : 'Create users with New user or Import users, or let them appear at their first sign-in through an external identity provider.'"
      (pageChange)="list.setPage($event)" (clearFilters)="list.clearFilters()" (retry)="list.reload()">
      <ng-template [appRows]="list.list.value()?.items ?? []" let-u>
        <td><a [routerLink]="['/users', u.id]"><strong>{{ u.displayName || u.username || u.email || u.id }}</strong></a>
          @if (u.username && u.displayName) { <div class="small muted">{{ u.username }}</div> }</td>
        <td>{{ u.email || '-' }}</td>
        <td>{{ u.source }} @if (u.isLocal) { <span class="badge">Local</span> }</td>
        <td><app-status [value]="u.status" />@if (u.locked) { <span class="badge badge-error">Locked</span> }</td>
        <td class="nowrap" [title]="u.lastLoginAt | isoUtc">{{ u.lastLoginAt | relTime: 'Never' }}</td>
      </ng-template>
    </app-data-table>`,
})
export class UserListPage {
  private readonly api = inject(ApiService);
  protected readonly session = inject(SessionService);
  /** Fixed per route (`users/idp` or `users/app`, route data). */
  protected readonly userType: UserType = inject(ActivatedRoute).snapshot.data['userType'] === 'IdpUser' ? 'IdpUser' : 'AppUser';
  protected readonly isIdp = this.userType === 'IdpUser';
  protected readonly list = pagedQuery<UserSummary>(['q', 'status'], q => this.api.users.list({ ...q, type: this.userType }));
  protected readonly cols: Column<UserSummary>[] = [
    { id: 'name', label: 'User' }, { id: 'email', label: 'Email' }, { id: 'source', label: 'Source' }, { id: 'status', label: 'Status' }, { id: 'last', label: 'Last sign-in' },
  ];
  protected search(q: string, status: string): void { this.list.setFilters({ q: q.trim(), status }); }
}
