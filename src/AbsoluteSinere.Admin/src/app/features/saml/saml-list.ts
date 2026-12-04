import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { ApiService, samlMetadataDownloadUrl } from '../../core/api.service';
import { loader, pagedQuery } from '../../core/loader';
import { SamlSpDetail } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { Column, SHARED } from '../../shared';

@Component({
  selector: 'app-saml-list',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <app-page-header title="SAML service providers" description="SaaS and legacy applications that use SAML 2.0 Web SSO with this platform as the identity provider.">
      @if (idp.value(); as i) { <a class="btn" [href]="downloadUrl(i)" download="idp-metadata.xml"><app-icon name="download" />Download IdP metadata (XML)</a> }
      @if (session.canWrite()) { <a class="btn btn-primary" routerLink="/saml/new"><app-icon name="plus" />New service provider</a> }
    </app-page-header>

    <form class="toolbar" role="search" aria-label="Filter service providers" (submit)="$event.preventDefault(); list.setFilters({ q: q.value.trim() })">
      <label class="sr-only" for="saml-q">Search service providers</label>
      <input #q id="saml-q" class="input" type="search" placeholder="Search by name or entity ID" [value]="list.get('q')" />
      <button type="submit" class="btn"><app-icon name="search" />Search</button>
      @if (list.hasFilters()) { <button type="button" class="btn btn-ghost" (click)="list.clearFilters()">Clear filters</button> }
    </form>

    <app-data-table caption="SAML service providers" [columns]="cols" [state]="list.list.state()" [error]="list.list.error()" [hasFilters]="list.hasFilters()"
      [total]="list.list.value()?.total" [page]="list.page()" [pageSize]="list.list.value()?.pageSize ?? 25"
      emptyTitle="No SAML service providers" emptyText="Import an SP's metadata to configure SAML single sign-on in a few steps."
      (pageChange)="list.setPage($event)" (clearFilters)="list.clearFilters()" (retry)="list.reload()">
      @if (session.canWrite()) { <a empty-action class="btn btn-primary" routerLink="/saml/new"><app-icon name="plus" />New service provider</a> }
      <ng-template [appRows]="list.list.value()?.items ?? []" let-s>
        <td><a [routerLink]="['/saml', s.id]"><strong>{{ s.displayName }}</strong></a></td>
        <td><app-copy-field [value]="s.entityId" label="entity ID" /></td>
        <td><a [routerLink]="['/applications', s.applicationId]">{{ s.applicationName }}</a></td>
        <td class="num">{{ s.acsEndpoints.length }}</td>
        <td><app-status [value]="s.status" /></td>
      </ng-template>
    </app-data-table>`,
})
export class SamlListPage {
  private readonly api = inject(ApiService);
  protected readonly session = inject(SessionService);
  protected readonly idp = loader(() => this.api.saml.idp());
  protected readonly downloadUrl = samlMetadataDownloadUrl;
  protected readonly list = pagedQuery<SamlSpDetail>(['q'], q => this.api.saml.list(q));
  protected readonly cols: Column<SamlSpDetail>[] = [
    { id: 'name', label: 'Name' }, { id: 'entity', label: 'Entity ID' }, { id: 'app', label: 'Application' },
    { id: 'acs', label: 'ACS endpoints', numeric: true }, { id: 'status', label: 'Status' },
  ];
}
