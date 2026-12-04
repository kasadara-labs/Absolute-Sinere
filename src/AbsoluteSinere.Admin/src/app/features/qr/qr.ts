import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { ApiService } from '../../core/api.service';
import { loader, pagedQuery } from '../../core/loader';
import { QrLoginInfo } from '../../core/models';
import { Column, SHARED } from '../../shared';

/** Status values are free-form strings in the contract; these are the expected ones for filtering. */
export const QR_STATUSES = ['Pending', 'Scanned', 'Approved', 'Denied', 'Consumed', 'Expired'] as const;

@Component({
  selector: 'app-qr',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <app-page-header title="QR login" description="Sign in on a browser by scanning a QR code with a device where the user is already signed in." />

    <div class="grid-2">
      <section class="card" aria-labelledby="how-h">
        <h2 id="how-h">How it is enabled</h2>
        <p>QR login is enabled <strong>per application</strong>: edit an application and tick <em>Allow QR login</em>.
          The approving device shows the target application, browser details and a matching code before the user approves.</p>
        <a class="btn btn-sm" routerLink="/applications"><app-icon name="apps" [size]="16" />Go to applications</a>
      </section>
      <section class="card" aria-labelledby="limits-h">
        <h2 id="limits-h">Platform limits</h2>
        @if (settings.value(); as s) {
          <dl class="kv mb-0"><dt>Challenge lifetime</dt><dd>{{ s.qrChallengeLifetimeSeconds | duration }}</dd></dl>
          <p class="small muted mt-2">Configured in server settings (read-only here).</p>
        } @else if (settings.error(); as e) { <p class="error-text">{{ e.userMessage }}</p> } @else { <p class="muted" role="status">Loading...</p> }
      </section>
    </div>

    <h2 class="mt-6">Recent QR login challenges</h2>
    <div class="toolbar">
      <label for="qr-status" class="label">Status</label>
      <select id="qr-status" class="select" [value]="list.get('status')" (change)="setStatus($event)">
        <option value="">All statuses</option>
        @for (s of statuses; track s) { <option [value]="s">{{ s }}</option> }
      </select>
      <a class="btn btn-sm btn-ghost" routerLink="/audit" [queryParams]="{ q: 'qr' }">QR login audit events</a>
    </div>
    <app-data-table caption="QR login challenges" [columns]="cols" [state]="list.list.state()" [error]="list.list.error()" [hasFilters]="list.hasFilters()"
      [total]="list.list.value()?.total" [page]="list.page()" [pageSize]="list.list.value()?.pageSize ?? 25"
      emptyTitle="No QR login challenges" emptyText="Challenges appear when users choose QR sign-in on a browser."
      (pageChange)="list.setPage($event)" (clearFilters)="list.clearFilters()" (retry)="list.reload()">
      <ng-template [appRows]="list.list.value()?.items ?? []" let-c>
        <td>{{ c.applicationName || '-' }}</td>
        <td><app-status [value]="c.status" /></td>
        <td>@if (c.approvedUserId) { <a [routerLink]="['/users', c.approvedUserId]">{{ c.approvedUserName || c.approvedUserId }}</a> } @else { - }</td>
        <td class="nowrap" [title]="c.createdAt | isoUtc">{{ c.createdAt | dateTime }}</td>
        <td class="nowrap" [title]="c.scannedAt | isoUtc">{{ c.scannedAt | dateTime }}</td>
        <td class="nowrap" [title]="c.decidedAt | isoUtc">{{ c.decidedAt | dateTime }}</td>
        <td class="nowrap" [title]="c.expiresAt | isoUtc">{{ c.expiresAt | dateTime }}</td>
        <td class="mono small">{{ c.requestIp || '-' }}</td>
      </ng-template>
    </app-data-table>`,
})
export class QrPage {
  private readonly api = inject(ApiService);
  protected readonly statuses = QR_STATUSES;
  protected readonly settings = loader(() => this.api.settings());
  protected readonly list = pagedQuery<QrLoginInfo>(['status'], q => this.api.qrLogins(q));
  protected readonly cols: Column<QrLoginInfo>[] = [
    { id: 'app', label: 'Application' }, { id: 'status', label: 'Status' }, { id: 'user', label: 'Approved by' }, { id: 'created', label: 'Created' },
    { id: 'scanned', label: 'Scanned' }, { id: 'decided', label: 'Decided' }, { id: 'expires', label: 'Expires' }, { id: 'ip', label: 'Request IP' },
  ];
  protected setStatus(e: Event): void { this.list.setFilters({ status: e.target instanceof HTMLSelectElement ? e.target.value : '' }); }
}
