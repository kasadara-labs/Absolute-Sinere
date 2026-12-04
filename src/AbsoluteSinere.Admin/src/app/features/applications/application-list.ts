import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { ApiService } from '../../core/api.service';
import { pagedQuery } from '../../core/loader';
import { APPLICATION_KINDS, ApplicationInfo } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { Column, SHARED } from '../../shared';
import { ApplicationActions } from './application-actions';

@Component({
  selector: 'app-application-list',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  providers: [ApplicationActions],
  template: `
    <app-page-header title="Applications" description="Every OIDC, SAML, API or service consumer registered with the identity platform.">
      @if (session.canWrite()) { <a class="btn btn-primary" routerLink="/applications/new"><app-icon name="plus" />New application</a> }
    </app-page-header>

    <form class="toolbar" role="search" aria-label="Filter applications" (submit)="$event.preventDefault(); search(q.value, kind.value)">
      <label class="sr-only" for="app-q">Search applications</label>
      <input #q id="app-q" class="input" type="search" placeholder="Search by name, owner or audience" [value]="list.get('q')" />
      <label class="sr-only" for="app-kind">Kind</label>
      <select #kind id="app-kind" class="select" [value]="list.get('kind')" (change)="search(q.value, kind.value)">
        <option value="">All kinds</option>
        @for (k of kinds; track k) { <option [value]="k">{{ k }}</option> }
      </select>
      <button type="submit" class="btn"><app-icon name="search" />Search</button>
      @if (list.hasFilters()) { <button type="button" class="btn btn-ghost" (click)="list.clearFilters()">Clear filters</button> }
    </form>

    <app-data-table caption="Applications" [columns]="cols" [state]="list.list.state()" [error]="list.list.error()"
      [hasFilters]="list.hasFilters()" [total]="list.list.value()?.total" [page]="list.page()" [pageSize]="list.list.value()?.pageSize ?? 25"
      emptyTitle="No applications yet" emptyText="Register an application to add OIDC clients, SAML service providers, roles and API keys."
      (pageChange)="list.setPage($event)" (clearFilters)="list.clearFilters()" (retry)="list.reload()">
      @if (session.canWrite()) { <a empty-action class="btn btn-primary" routerLink="/applications/new"><app-icon name="plus" />New application</a> }
      <ng-template [appRows]="list.list.value()?.items ?? []" let-a>
        <td><a [routerLink]="['/applications', a.id]"><strong>{{ a.name }}</strong></a>
          @if (a.description) { <div class="small muted truncate">{{ a.description }}</div> }</td>
        <td>{{ a.kind }}</td>
        <td><app-status [value]="a.status" /></td>
        <td class="num">{{ a.clientCount }}</td>
        <td class="num">{{ a.samlCount }}</td>
        <td class="num">{{ a.roleCount }}</td>
        <td class="nowrap" [title]="a.updatedAt | isoUtc">{{ a.updatedAt | relTime }}</td>
        <td class="row-actions">
          @if (session.canWrite()) {
            <a class="btn btn-sm" [routerLink]="['/applications', a.id, 'edit']" [attr.aria-label]="'Edit ' + a.name">Edit</a>
            <button type="button" class="btn btn-sm" (click)="actions.toggle(a, reload)">{{ a.status === 'Active' ? 'Disable' : 'Enable' }}<span class="sr-only"> {{ a.name }}</span></button>
            <button type="button" class="btn btn-sm btn-ghost text-error" (click)="actions.remove(a, reload)"><app-icon name="trash" [size]="16" /><span class="sr-only">Delete {{ a.name }}</span></button>
          }
        </td>
      </ng-template>
    </app-data-table>`,
})
export class ApplicationListPage {
  private readonly api = inject(ApiService);
  protected readonly session = inject(SessionService);
  protected readonly actions = inject(ApplicationActions);
  protected readonly kinds = APPLICATION_KINDS;
  protected readonly list = pagedQuery<ApplicationInfo>(['q', 'kind'], q => this.api.applications.list(q));
  protected readonly reload = (): void => this.list.reload();
  protected readonly cols: Column<ApplicationInfo>[] = [
    { id: 'name', label: 'Name' }, { id: 'kind', label: 'Kind' }, { id: 'status', label: 'Status' },
    { id: 'clients', label: 'Clients', numeric: true }, { id: 'saml', label: 'SAML SPs', numeric: true }, { id: 'roles', label: 'Roles', numeric: true },
    { id: 'updated', label: 'Updated' }, { id: 'actions', label: 'Actions', srOnly: true },
  ];

  protected search(q: string, kind: string): void { this.list.setFilters({ q: q.trim(), kind }); }
}
