import { ChangeDetectionStrategy, Component, computed, inject } from '@angular/core';
import { ApiService } from '../../core/api.service';
import { pagedQuery } from '../../core/loader';
import { applicationLookup, applicationOptions } from '../../core/lookups';
import { ClientDetail } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { Column, SHARED } from '../../shared';
import { GRANT_LABELS } from './grants';

@Component({
  selector: 'app-client-list',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <app-page-header title="OIDC / OAuth clients" description="Applications that request tokens via OpenID Connect or OAuth 2.0.">
      @if (session.canWrite()) { <a class="btn btn-primary" routerLink="/clients/new"><app-icon name="plus" />New client</a> }
    </app-page-header>

    <form class="toolbar" role="search" aria-label="Filter clients" (submit)="$event.preventDefault(); search(q.value, list.get('applicationId'))">
      <label class="sr-only" for="cl-q">Search clients</label>
      <input #q id="cl-q" class="input" type="search" placeholder="Search by name or client ID" [value]="list.get('q')" />
      <app-typeahead ariaLabel="Filter by application" placeholder="All applications" [options]="appOptions()" [value]="list.get('applicationId')" (valueChange)="search(q.value, $event)" />
      <button type="submit" class="btn"><app-icon name="search" />Search</button>
      @if (list.hasFilters()) { <button type="button" class="btn btn-ghost" (click)="list.clearFilters()">Clear filters</button> }
    </form>

    <app-data-table caption="Clients" [columns]="cols" [state]="list.list.state()" [error]="list.list.error()" [hasFilters]="list.hasFilters()"
      [total]="list.list.value()?.total" [page]="list.page()" [pageSize]="list.list.value()?.pageSize ?? 25"
      emptyTitle="No clients yet" emptyText="Create a client to let a web, SPA, mobile or service application obtain tokens."
      (pageChange)="list.setPage($event)" (clearFilters)="list.clearFilters()" (retry)="list.reload()">
      @if (session.canWrite()) { <a empty-action class="btn btn-primary" routerLink="/clients/new"><app-icon name="plus" />New client</a> }
      <ng-template [appRows]="list.list.value()?.items ?? []" let-c>
        <td><a [routerLink]="['/clients', c.id]"><strong>{{ c.displayName }}</strong></a></td>
        <td><app-copy-field [value]="c.clientId" label="client ID" /></td>
        <td><a [routerLink]="['/applications', c.applicationId]">{{ c.applicationName }}</a></td>
        <td>{{ c.clientType }}</td>
        <td><span class="badge-list">@for (g of c.allowedGrantTypes; track g) { <span class="badge">{{ grantLabel(g) }}</span> }</span></td>
        <td><app-status [value]="c.status" /></td>
      </ng-template>
    </app-data-table>`,
})
export class ClientListPage {
  private readonly api = inject(ApiService);
  protected readonly session = inject(SessionService);
  protected readonly apps = applicationLookup();
  protected readonly appOptions = computed(() => applicationOptions(this.apps.value()));
  protected readonly list = pagedQuery<ClientDetail>(['q', 'applicationId'], q => this.api.clients.list(q));
  protected readonly cols: Column<ClientDetail>[] = [
    { id: 'name', label: 'Name' }, { id: 'clientId', label: 'Client ID' }, { id: 'app', label: 'Application' },
    { id: 'type', label: 'Type' }, { id: 'grants', label: 'Grant types' }, { id: 'status', label: 'Status' },
  ];

  protected grantLabel(g: string): string { return GRANT_LABELS[g]?.short ?? g; }
  protected search(q: string, applicationId: string): void { this.list.setFilters({ q: q.trim(), applicationId }); }
}
