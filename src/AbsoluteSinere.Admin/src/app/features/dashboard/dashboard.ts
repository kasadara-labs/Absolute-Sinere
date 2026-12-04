import { ChangeDetectionStrategy, Component, computed, inject } from '@angular/core';
import { ApiService } from '../../core/api.service';
import { daysUntil } from '../../core/format';
import { loader } from '../../core/loader';
import { AuditEvent, KeyInfo } from '../../core/models';
import { Column, SHARED } from '../../shared';

@Component({
  selector: 'app-dashboard',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <app-page-header title="Dashboard" description="Platform health at a glance.">
      <button type="button" class="btn" (click)="data.load()" [disabled]="data.loading()"><app-icon name="refresh" />Refresh</button>
    </app-page-header>

    <app-async [state]="data.state()" [error]="data.error()" [hasValue]="!!data.value()" what="dashboard" (retry)="data.load()">
      @if (data.value(); as d) {
        <section aria-labelledby="totals-h">
          <h2 id="totals-h" class="sr-only">Totals</h2>
          <div class="stat-grid">
            <a class="stat stat-link" routerLink="/applications"><div class="stat-label">Applications</div><div class="stat-value">{{ d.applications }}</div></a>
            <a class="stat stat-link" routerLink="/clients"><div class="stat-label">OIDC / OAuth clients</div><div class="stat-value">{{ d.clients }}</div></a>
            <a class="stat stat-link" routerLink="/saml"><div class="stat-label">SAML service providers</div><div class="stat-value">{{ d.samlServiceProviders }}</div></a>
            <a class="stat stat-link" routerLink="/users/idp"><div class="stat-label">IdP users</div><div class="stat-value">{{ d.idpUsers ?? '-' }}</div>
              <div class="small muted">Operate the platform</div></a>
            <a class="stat stat-link" routerLink="/users/app"><div class="stat-label">App users</div><div class="stat-value">{{ d.appUsers ?? '-' }}</div>
              <div class="small muted">Sign in to applications</div></a>
            <a class="stat stat-link" routerLink="/sessions"><div class="stat-label">Active sessions</div><div class="stat-value">{{ d.activeSessions }}</div></a>
            <a class="stat stat-link" routerLink="/api-keys"><div class="stat-label">API keys</div><div class="stat-value">{{ d.apiKeys }}</div></a>
          </div>
        </section>

        <div class="grid-2">
          <section class="card" aria-labelledby="outcomes-h">
            <div class="card-header"><h2 id="outcomes-h">Authentication, last 24 hours</h2></div>
            @if (outcomeTotal() === 0) {
              <p class="muted">No authentication events in the last 24 hours.</p>
            } @else {
              <dl class="kv">
                <dt>Successful</dt><dd class="num"><strong>{{ d.authOutcomes24h.success }}</strong> ({{ successPct() }}%)</dd>
                <dt>Failed</dt><dd class="num"><strong>{{ d.authOutcomes24h.failure }}</strong> ({{ 100 - successPct() }}%)</dd>
              </dl>
              <div class="ratio-bar" role="img" [attr.aria-label]="successPct() + '% of ' + outcomeTotal() + ' sign-ins succeeded'">
                <span class="ratio-ok" [style.width.%]="successPct()"></span><span class="ratio-fail" [style.width.%]="100 - successPct()"></span>
              </div>
              <p class="small muted mt-2"><span class="legend legend-ok"></span>Success <span class="legend legend-fail"></span>Failure</p>
            }
          </section>

          <section class="card" aria-labelledby="fed-h">
            <div class="card-header"><h2 id="fed-h">External identity providers</h2><a routerLink="/federation" class="small">Manage</a></div>
            @if (!d.federationProviders.length) {
              <p class="muted">No external identity providers configured. <a routerLink="/federation/new">Add Entra ID, Okta or another OIDC provider</a>.</p>
            } @else {
              <ul class="plain-list">
                @for (p of d.federationProviders; track p.id) {
                  <li><a [routerLink]="['/federation', p.id]">{{ p.displayName }}</a> <app-status [value]="p.status" /></li>
                }
              </ul>
            }
          </section>
        </div>

        <section class="card" aria-labelledby="keys-h">
          <div class="card-header"><h2 id="keys-h">Keys expiring within 30 days</h2><a routerLink="/keys" class="small">Keys and certificates</a></div>
          <app-data-table caption="Expiring keys" [columns]="keyCols" state="ready" emptyTitle="No keys expiring soon"
            emptyText="All active signing keys and SAML certificates are valid for more than 30 days.">
            <ng-template [appRows]="d.expiringKeys" let-k>
              <td class="mono">{{ k.kid }}</td>
              <td>{{ k.use }}</td>
              <td><app-status [value]="k.status" /></td>
              <td [title]="k.expiresAt | isoUtc">{{ k.expiresAt | dateTime }}
                <app-status [value]="expiryLabel(k)" [tone]="(days(k) ?? 0) < 7 ? 'error' : 'warning'" /></td>
            </ng-template>
          </app-data-table>
        </section>

        <section class="card" aria-labelledby="fail-h">
          <div class="card-header"><h2 id="fail-h">Recent failures</h2><a routerLink="/audit" [queryParams]="{ outcome: 'failure' }" class="small">View in audit log</a></div>
          <app-data-table caption="Recent failures" [columns]="failCols" state="ready" emptyTitle="No recent failures"
            emptyText="No failed authentication or security events were recorded recently.">
            <ng-template [appRows]="d.recentFailures" let-e>
              <td class="nowrap" [title]="e.timestamp | isoUtc">{{ e.timestamp | dateTime }}</td>
              <td class="mono small">{{ e.eventType }}</td>
              <td>{{ e.actorName || e.actorId || '-' }}</td>
              <td class="mono small">{{ e.clientId || '-' }}</td>
              <td class="mono small">{{ e.ipAddress || '-' }}</td>
            </ng-template>
          </app-data-table>
        </section>
      }
    </app-async>`,
})
export class DashboardPage {
  private readonly api = inject(ApiService);
  protected readonly data = loader(() => this.api.dashboard());
  protected readonly outcomeTotal = computed(() => {
    const o = this.data.value()?.authOutcomes24h;
    return o ? o.success + o.failure : 0;
  });
  protected readonly successPct = computed(() => {
    const o = this.data.value()?.authOutcomes24h;
    const total = this.outcomeTotal();
    return o && total ? Math.round((o.success / total) * 100) : 0;
  });

  protected readonly keyCols: Column<KeyInfo>[] = [
    { id: 'kid', label: 'Key ID' }, { id: 'use', label: 'Use' }, { id: 'status', label: 'Status' }, { id: 'expires', label: 'Expires' },
  ];
  protected readonly failCols: Column<AuditEvent>[] = [
    { id: 'time', label: 'Time' }, { id: 'event', label: 'Event' }, { id: 'actor', label: 'Actor' }, { id: 'client', label: 'Client' }, { id: 'ip', label: 'IP address' },
  ];

  protected days(k: KeyInfo): number | null { return daysUntil(k.expiresAt); }
  protected expiryLabel(k: KeyInfo): string {
    const d = this.days(k);
    if (d === null) return 'Unknown';
    if (d < 0) return 'Expired';
    return d === 0 ? 'Expires today' : `${d} day${d === 1 ? '' : 's'} left`;
  }
}
