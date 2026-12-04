import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { ApiService } from '../../core/api.service';
import { loader, pagedQuery } from '../../core/loader';
import { DeviceAuthorizationInfo } from '../../core/models';
import { Column, SHARED } from '../../shared';

/** Status values are free-form strings in the contract; these are the expected ones for filtering. */
export const DEVICE_STATUSES = ['Pending', 'Approved', 'Denied', 'Consumed', 'Expired'] as const;

@Component({
  selector: 'app-device',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <app-page-header title="Device authorization" description="OAuth 2.0 Device Authorization Grant (RFC 8628) for TVs, consoles and command-line tools." />

    <div class="grid-2">
      <section class="card" aria-labelledby="how-h">
        <h2 id="how-h">How it is enabled</h2>
        <p>The device code grant is enabled <strong>per client</strong>: open a client and tick
          <em>Device authorization (device code)</em> under grant types. Users approve at <code>/activate</code>.</p>
        <p class="small muted">Untrusted clients show users an extra phishing warning on the activation page. Only first-party devices should be marked trusted.</p>
        <a class="btn btn-sm" routerLink="/clients"><app-icon name="client" [size]="16" />Go to clients</a>
      </section>
      <section class="card" aria-labelledby="limits-h">
        <h2 id="limits-h">Platform limits</h2>
        @if (settings.value(); as s) {
          <dl class="kv mb-0">
            <dt>User code lifetime</dt><dd>{{ s.deviceCodeLifetimeSeconds | duration }}</dd>
            <dt>Minimum polling interval</dt><dd>{{ s.deviceCodeIntervalSeconds | duration }}</dd>
          </dl>
          <p class="small muted mt-2">Configured in server settings (read-only here).</p>
        } @else if (settings.error(); as e) { <p class="error-text">{{ e.userMessage }}</p> } @else { <p class="muted" role="status">Loading...</p> }
      </section>
    </div>

    <h2 class="mt-6">Recent device authorizations</h2>
    <div class="toolbar">
      <label for="d-status" class="label">Status</label>
      <select id="d-status" class="select" [value]="list.get('status')" (change)="setStatus($event)">
        <option value="">All statuses</option>
        @for (s of statuses; track s) { <option [value]="s">{{ s }}</option> }
      </select>
    </div>
    <app-data-table caption="Device authorizations" [columns]="cols" [state]="list.list.state()" [error]="list.list.error()" [hasFilters]="list.hasFilters()"
      [total]="list.list.value()?.total" [page]="list.page()" [pageSize]="list.list.value()?.pageSize ?? 25"
      emptyTitle="No device authorizations" emptyText="Requests appear here when a device starts the device code flow."
      (pageChange)="list.setPage($event)" (clearFilters)="list.clearFilters()" (retry)="list.reload()">
      <ng-template [appRows]="list.list.value()?.items ?? []" let-d>
        <td>{{ d.clientName }}<div class="small"><a routerLink="/clients" [queryParams]="{ q: d.clientId }" class="mono">{{ d.clientId }}</a></div></td>
        <td><span class="badge-list">@for (s of d.scopes; track s) { <span class="badge mono">{{ s }}</span> }</span></td>
        <td><app-status [value]="d.status" /></td>
        <td>@if (d.userId) { <a [routerLink]="['/users', d.userId]">{{ d.userName || d.userId }}</a> } @else { - }</td>
        <td class="nowrap" [title]="d.createdAt | isoUtc">{{ d.createdAt | dateTime }}</td>
        <td class="nowrap" [title]="d.expiresAt | isoUtc">{{ d.expiresAt | dateTime }}</td>
        <td class="nowrap" [title]="d.decidedAt | isoUtc">{{ d.decidedAt | dateTime }}</td>
        <td class="mono small">{{ d.requestIp || '-' }}</td>
      </ng-template>
    </app-data-table>`,
})
export class DevicePage {
  private readonly api = inject(ApiService);
  protected readonly statuses = DEVICE_STATUSES;
  protected readonly settings = loader(() => this.api.settings());
  protected readonly list = pagedQuery<DeviceAuthorizationInfo>(['status'], q => this.api.deviceAuthorizations(q));
  protected readonly cols: Column<DeviceAuthorizationInfo>[] = [
    { id: 'client', label: 'Client' }, { id: 'scopes', label: 'Scopes' }, { id: 'status', label: 'Status' }, { id: 'user', label: 'User' },
    { id: 'created', label: 'Requested' }, { id: 'expires', label: 'Expires' }, { id: 'decided', label: 'Decided' }, { id: 'ip', label: 'Request IP' },
  ];
  protected setStatus(e: Event): void { this.list.setFilters({ status: e.target instanceof HTMLSelectElement ? e.target.value : '' }); }
}
