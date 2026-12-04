import { ChangeDetectionStrategy, Component, computed, ElementRef, inject, signal, viewChild } from '@angular/core';
import { ApiService } from '../../core/api.service';
import { errorLine, toApiError } from '../../core/api-error';
import { daysUntil } from '../../core/format';
import { optInt } from '../../core/forms';
import { pagedQuery } from '../../core/loader';
import { applicationLookup, applicationOptions } from '../../core/lookups';
import { ApiKeyInfo } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { ConfirmService, ToastService } from '../../core/ui.services';
import { Column, SHARED } from '../../shared';

@Component({
  selector: 'app-api-key-list',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <app-page-header title="API keys" description="Long-lived keys for service principals calling protected APIs. Keys are shown once and stored hashed.">
      @if (session.canWrite()) { <a class="btn btn-primary" routerLink="/api-keys/new"><app-icon name="plus" />New API key</a> }
    </app-page-header>

    @if (revealed(); as r) {
      <app-secret-reveal [secret]="r.key" label="API key" [title]="'New key for ' + r.name" (done)="revealed.set(null)" />
    }

    <form class="toolbar" role="search" aria-label="Filter API keys" (submit)="$event.preventDefault(); search(q.value, list.get('applicationId'))">
      <label class="sr-only" for="k-q">Search API keys</label>
      <input #q id="k-q" class="input" type="search" placeholder="Search by name or prefix" [value]="list.get('q')" />
      <app-typeahead ariaLabel="Filter by application" placeholder="All applications" [options]="appOptions()" [value]="list.get('applicationId')" (valueChange)="search(q.value, $event)" />
      <button type="submit" class="btn"><app-icon name="search" />Search</button>
      @if (list.hasFilters()) { <button type="button" class="btn btn-ghost" (click)="list.clearFilters()">Clear filters</button> }
    </form>

    <app-data-table caption="API keys" [columns]="cols" [state]="list.list.state()" [error]="list.list.error()" [hasFilters]="list.hasFilters()"
      [total]="list.list.value()?.total" [page]="list.page()" [pageSize]="list.list.value()?.pageSize ?? 25"
      emptyTitle="No API keys" emptyText="Create an API key for a service principal that needs to call an API without OAuth."
      (pageChange)="list.setPage($event)" (clearFilters)="list.clearFilters()" (retry)="list.reload()">
      @if (session.canWrite()) { <a empty-action class="btn btn-primary" routerLink="/api-keys/new"><app-icon name="plus" />New API key</a> }
      <ng-template [appRows]="list.list.value()?.items ?? []" let-k>
        <td><strong>{{ k.name }}</strong>@if (k.createdBy) { <div class="small muted">by {{ k.createdBy }}</div> }</td>
        <td><app-copy-field [value]="k.prefix" label="key prefix" /></td>
        <td>{{ k.servicePrincipalName }}</td>
        <td><a [routerLink]="['/applications', k.applicationId]">{{ k.applicationName }}</a></td>
        <td><span class="badge-list">@for (s of k.scopes; track s) { <span class="badge mono">{{ s }}</span> } @empty { <span class="muted">-</span> }</span></td>
        <td><app-status [value]="k.state" />
          @if (k.state === 'Active' && expiringSoon(k)) { <app-status value="Expiring" [label]="'Expires in ' + daysLeft(k) + 'd'" /> }</td>
        <td class="nowrap" [title]="k.expiresAt | isoUtc">{{ k.expiresAt | dateTime: 'Never' }}</td>
        <td class="nowrap" [title]="k.lastUsedAt | isoUtc">{{ k.lastUsedAt | relTime: 'Never' }}</td>
        <td class="row-actions">@if (session.canWrite() && k.state === 'Active') {
          <button type="button" class="btn btn-sm" (click)="openRotate(k)">Rotate<span class="sr-only"> {{ k.name }}</span></button>
          <button type="button" class="btn btn-sm btn-ghost" (click)="revoke(k)">Revoke<span class="sr-only"> {{ k.name }}</span></button>
        }</td>
      </ng-template>
    </app-data-table>

    <dialog class="modal" #rotateDlg aria-labelledby="rotate-h" aria-describedby="rotate-desc">
      @if (rotating(); as k) {
        <form (submit)="$event.preventDefault(); rotate(k)">
          <h2 id="rotate-h">Rotate {{ k.name }}</h2>
          <p id="rotate-desc" class="muted">A new key is issued now. The current key ({{ k.prefix }}...) keeps working for the overlap period so you can redeploy, then it is revoked.</p>
          <div class="field">
            <label for="rot-overlap">Overlap before revoking the old key (minutes)</label>
            <span class="hint" id="rot-overlap-hint">0 revokes the old key immediately. Maximum 10080 (7 days).</span>
            <input id="rot-overlap" class="input" type="number" min="0" max="10080" [value]="overlap()" (input)="onNum($event, overlap.set)"
              aria-describedby="rot-overlap-hint" [attr.aria-invalid]="overlapInvalid() ? 'true' : null" />
            @if (overlapInvalid()) { <span class="error-text">Enter a whole number between 0 and 10080.</span> }
          </div>
          <div class="field">
            <label for="rot-exp">New key expires after</label>
            <select id="rot-exp" class="select" [value]="rotDays()" (change)="onNum($event, rotDays.set)">
              <option value="30">30 days</option><option value="90">90 days</option><option value="180">180 days</option><option value="365">1 year</option><option value="0">Never (not recommended)</option>
            </select>
          </div>
          @if (rotateError(); as e) { <p class="error-text" role="alert">{{ e }}</p> }
          <div class="btn-row dialog-actions">
            <button type="button" class="btn" (click)="rotateDlg.close()">Cancel</button>
            <button type="submit" class="btn btn-danger" [disabled]="busy() || overlapInvalid()">{{ busy() ? 'Rotating...' : 'Rotate key' }}</button>
          </div>
        </form>
      }
    </dialog>`,
})
export class ApiKeyListPage {
  private readonly api = inject(ApiService);
  private readonly toast = inject(ToastService);
  private readonly confirm = inject(ConfirmService);
  protected readonly session = inject(SessionService);
  protected readonly apps = applicationLookup();
  protected readonly appOptions = computed(() => applicationOptions(this.apps.value()));
  protected readonly list = pagedQuery<ApiKeyInfo>(['q', 'applicationId'], q => this.api.apiKeys.list(q));
  protected readonly cols: Column<ApiKeyInfo>[] = [
    { id: 'name', label: 'Name' }, { id: 'prefix', label: 'Prefix' }, { id: 'sp', label: 'Service principal' }, { id: 'app', label: 'Application' },
    { id: 'scopes', label: 'Scopes' }, { id: 'state', label: 'State' }, { id: 'exp', label: 'Expires' }, { id: 'used', label: 'Last used' }, { id: 'x', label: 'Actions', srOnly: true },
  ];

  protected readonly revealed = signal<{ name: string; key: string } | null>(null);
  protected readonly rotating = signal<ApiKeyInfo | null>(null);
  protected readonly overlap = signal('60');
  protected readonly rotDays = signal('90');
  protected readonly busy = signal(false);
  protected readonly rotateError = signal<string | null>(null);
  private readonly rotateDlg = viewChild.required<ElementRef<HTMLDialogElement>>('rotateDlg');

  protected search(q: string, applicationId: string): void { this.list.setFilters({ q: q.trim(), applicationId }); }
  protected daysLeft(k: ApiKeyInfo): number { return daysUntil(k.expiresAt) ?? Number.POSITIVE_INFINITY; }
  protected expiringSoon(k: ApiKeyInfo): boolean { const d = daysUntil(k.expiresAt); return d !== null && d >= 0 && d <= 14; }

  protected overlapInvalid(): boolean {
    const n = Number(this.overlap());
    return this.overlap() === '' || !Number.isInteger(n) || n < 0 || n > 10080;
  }

  protected onNum(e: Event, sink: (v: string) => void): void {
    if (e.target instanceof HTMLInputElement || e.target instanceof HTMLSelectElement) sink(e.target.value);
  }

  protected openRotate(k: ApiKeyInfo): void {
    this.rotating.set(k);
    this.overlap.set('60');
    this.rotDays.set('90');
    this.rotateError.set(null);
    this.rotateDlg().nativeElement.showModal();
  }

  protected rotate(k: ApiKeyInfo): void {
    if (this.overlapInvalid()) return;
    const days = optInt(this.rotDays());
    this.busy.set(true);
    this.api.apiKeys.rotate(k.id, { revokeOldAfterMinutes: Number(this.overlap()), expiresInDays: days && days > 0 ? days : undefined }).subscribe({
      next: res => {
        this.busy.set(false);
        this.rotateDlg().nativeElement.close();
        this.rotating.set(null);
        this.revealed.set({ name: res.info.name, key: res.key });
        this.list.reload();
      },
      error: (e: unknown) => { this.busy.set(false); this.rotateError.set(errorLine(e)); },
    });
  }

  protected async revoke(k: ApiKeyInfo): Promise<void> {
    if (!(await this.confirm.confirm({
      title: `Revoke ${k.name}?`, message: `Requests using ${k.prefix}... will be rejected immediately. This cannot be undone; create a new key if access is needed again.`,
      confirmLabel: 'Revoke key', danger: true,
    }))) return;
    this.api.apiKeys.revoke(k.id).subscribe({
      next: () => { this.toast.success('S5007', `${k.name} revoked.`); this.list.reload(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }
}
