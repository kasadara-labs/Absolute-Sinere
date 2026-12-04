import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { ApiService } from '../../core/api.service';
import { loader } from '../../core/loader';
import { FederationProviderInfo } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { Column, SHARED } from '../../shared';
import { KIND_LABELS } from './kinds';

@Component({
  selector: 'app-federation-list',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <app-page-header title="External identity providers" description="Identity sources users can sign in with: Microsoft Entra ID, Okta or any OpenID Connect identity provider.">
      @if (session.canWrite()) { <a class="btn btn-primary" routerLink="/federation/new"><app-icon name="plus" />New provider</a> }
    </app-page-header>
    <app-data-table caption="External identity providers" [columns]="cols" [state]="list.state()" [error]="list.error()" (retry)="list.load()"
      emptyTitle="No external identity providers" emptyText="Connect Microsoft Entra ID, Okta or another OpenID Connect provider so workforce users can sign in with their existing accounts.">
      @if (session.canWrite()) { <a empty-action class="btn btn-primary" routerLink="/federation/new"><app-icon name="plus" />New provider</a> }
      <ng-template [appRows]="list.value() ?? []" let-p>
        <td><a [routerLink]="['/federation', p.id]"><strong>{{ p.displayName }}</strong></a><div class="small muted mono">{{ p.name }}</div></td>
        <td>{{ kindLabel(p.kind) }}</td>
        <td class="mono small truncate" [title]="p.authority">{{ p.authority }}</td>
        <td>{{ p.allowJitProvisioning ? 'Yes' : 'No' }}</td>
        <td><app-status [value]="p.status" /></td>
      </ng-template>
    </app-data-table>`,
})
export class FederationListPage {
  private readonly api = inject(ApiService);
  protected readonly session = inject(SessionService);
  protected readonly list = loader(() => this.api.federation.list());
  protected readonly cols: Column<FederationProviderInfo>[] = [
    { id: 'name', label: 'Provider', sort: p => p.displayName }, { id: 'kind', label: 'Type', sort: p => p.kind },
    { id: 'authority', label: 'Authority' }, { id: 'jit', label: 'JIT provisioning' }, { id: 'status', label: 'Status', sort: p => p.status },
  ];
  protected kindLabel(k: string): string { return KIND_LABELS[k]?.label ?? k; }
}
