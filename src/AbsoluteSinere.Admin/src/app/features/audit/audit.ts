import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { ApiService } from '../../core/api.service';
import { loader, pagedQuery } from '../../core/loader';
import { MESSAGE_CODE } from '../../core/api-error';
import { MessageCatalog } from '../../core/messages.service';
import { AuditEvent } from '../../core/models';
import { Column, SHARED } from '../../shared';

/** ISO instant -> value for <input type="datetime-local"> in the browser's time zone. */
function toLocalInput(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** datetime-local value (local time) -> ISO-8601 UTC instant. */
function fromLocalInput(value: string): string {
  if (!value) return '';
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? '' : d.toISOString();
}

@Component({
  selector: 'app-audit',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <app-page-header title="Audit log" description="Authentication and administrative security events. Secrets and tokens are never recorded.">
      <a class="btn" [href]="exportUrl()" download><app-icon name="download" />Export CSV</a>
    </app-page-header>

    <form class="filter-grid card" role="search" aria-label="Filter audit events" (submit)="$event.preventDefault(); apply(eventType() ?? list.get('eventType'), outcome.value, from.value, to.value, q.value, code.value)">
      <div class="field">
        <span class="label" id="a-type-l">Event type</span>
        <app-typeahead ariaLabel="Event type" placeholder="All events" [options]="eventTypeOptions()" [value]="list.get('eventType')" (valueChange)="eventType.set($event)" />
      </div>
      <div class="field">
        <label for="a-outcome">Outcome</label>
        <select #outcome id="a-outcome" class="select" [value]="list.get('outcome')">
          <option value="">All outcomes</option><option value="success">Success</option><option value="failure">Failure</option><option value="info">Info</option>
        </select>
      </div>
      <div class="field">
        <label for="a-from">From <span class="muted small">(local time)</span></label>
        <input #from id="a-from" class="input" type="datetime-local" [value]="fromLocal()" [attr.aria-invalid]="rangeError() ? 'true' : null" aria-describedby="a-range-err" />
      </div>
      <div class="field">
        <label for="a-to">To <span class="muted small">(local time)</span></label>
        <input #to id="a-to" class="input" type="datetime-local" [value]="toLocal()" [attr.aria-invalid]="rangeError() ? 'true' : null" aria-describedby="a-range-err" />
      </div>
      <div class="field">
        <label for="a-code">Message code</label>
        <input #code id="a-code" class="input mono" placeholder="e.g. E2008" maxlength="5" spellcheck="false" autocomplete="off" [value]="list.get('code')"
          aria-describedby="a-code-hint" [attr.aria-invalid]="codeError() ? 'true' : null" />
        <span class="hint" id="a-code-hint">The code a user reported (letter + 4 digits). <a routerLink="/messages">Look up codes</a></span>
      </div>
      <div class="field">
        <label for="a-q">Text</label>
        <input #q id="a-q" class="input" type="search" placeholder="Actor, target, client, IP, correlation ID" [value]="list.get('q')" />
      </div>
      <div class="btn-row filter-actions">
        <button type="submit" class="btn btn-primary"><app-icon name="search" />Apply filters</button>
        @if (list.hasFilters()) { <button type="button" class="btn btn-ghost" (click)="rangeError.set(null); codeError.set(null); eventType.set(null); list.clearFilters()">Clear</button> }
      </div>
      <p class="error-text filter-error" id="a-range-err" role="alert">@if (rangeError(); as e) { <app-icon name="alert" [size]="14" /> {{ e }} }@if (codeError(); as e) { <app-icon name="alert" [size]="14" /> {{ e }} }</p>
    </form>

    <app-data-table caption="Audit events" [columns]="cols" [state]="list.list.state()" [error]="list.list.error()" [hasFilters]="list.hasFilters()"
      [total]="list.list.value()?.total" [page]="list.page()" [pageSize]="list.list.value()?.pageSize ?? 25"
      emptyTitle="No audit events" emptyText="Events appear as users sign in and administrators make changes."
      (pageChange)="list.setPage($event)" (clearFilters)="list.clearFilters()" (retry)="list.reload()">
      <ng-template [appRows]="list.list.value()?.items ?? []" let-e>
        <td class="nowrap" [title]="e.timestamp | isoUtc">{{ e.timestamp | dateTime }}</td>
        <td class="mono small">{{ e.eventType }}</td>
        <td><app-status [value]="e.outcome" /></td>
        <td>@if (e.code) { <a class="mono small msg-code-link" routerLink="/messages" [queryParams]="{ q: e.code }" [title]="catalog.title(e.code)">{{ e.code }}</a> } @else { <span class="muted">-</span> }</td>
        <td>{{ e.actorName || e.actorId || '-' }}@if (e.actorType) { <div class="small muted">{{ e.actorType }}</div> }</td>
        <td>@if (e.targetType) { <span class="small muted">{{ e.targetType }}</span> } <span class="mono small">{{ e.targetId || '-' }}</span></td>
        <td class="mono small">{{ e.clientId || '-' }}</td>
        <td class="mono small">{{ e.ipAddress || '-' }}</td>
        <td class="row-actions"><button type="button" class="btn btn-sm" (click)="selected.set(e)">Details<span class="sr-only"> for event {{ e.id }}</span></button></td>
      </ng-template>
    </app-data-table>

    <app-drawer [title]="'Event ' + (selected()?.id ?? '')" [open]="!!selected()" (closed)="selected.set(null)">
      @if (selected(); as e) {
        <dl class="kv kv-stacked">
          <dt>Time</dt><dd>{{ e.timestamp | dateTime }} <span class="small muted">({{ e.timestamp | isoUtc }})</span></dd>
          <dt>Event type</dt><dd class="mono">{{ e.eventType }}</dd>
          <dt>Outcome</dt><dd><app-status [value]="e.outcome" /></dd>
          <dt>Message code</dt><dd>@if (e.code) { <span class="mono">{{ e.code }}</span> - {{ catalog.title(e.code) }} <a class="small" routerLink="/messages" [queryParams]="{ q: e.code }">Details</a> } @else { - }</dd>
          <dt>Actor</dt><dd>{{ e.actorName || '-' }} <span class="small muted">{{ e.actorType }}</span>@if (e.actorId) { <app-copy-field [value]="e.actorId" label="actor ID" /> }</dd>
          <dt>Target</dt><dd>{{ e.targetType || '-' }}@if (e.targetId) { <app-copy-field [value]="e.targetId" label="target ID" /> }</dd>
          <dt>Client</dt><dd class="mono">{{ e.clientId || '-' }}</dd>
          <dt>IP address</dt><dd class="mono">{{ e.ipAddress || '-' }}</dd>
          <dt>Correlation ID</dt><dd>@if (e.correlationId) { <app-copy-field [value]="e.correlationId" label="correlation ID" /> } @else { - }</dd>
        </dl>
        <h3>Details</h3>
        @if (e.details) { <pre class="code-block">{{ pretty(e.details) }}</pre> } @else { <p class="muted">No additional details.</p> }
      }
    </app-drawer>`,
})
export class AuditPage {
  private readonly api = inject(ApiService);
  protected readonly eventTypes = loader(() => this.api.audit.eventTypes());
  protected readonly eventTypeOptions = computed(() => (this.eventTypes.value() ?? []).map(t => ({ id: t, label: t })));
  /** Pending event-type choice (null = unchanged); applied with the other filters. */
  protected readonly eventType = signal<string | null>(null);
  protected readonly catalog = inject(MessageCatalog);
  protected readonly list = pagedQuery<AuditEvent>(['eventType', 'outcome', 'from', 'to', 'q', 'code'], q => this.api.audit.list(q));
  protected readonly codeError = signal<string | null>(null);
  protected readonly selected = signal<AuditEvent | null>(null);
  protected readonly rangeError = signal<string | null>(null);
  protected readonly fromLocal = computed(() => { const v = this.list.params()['from']; return v ? toLocalInput(v) : ''; });
  protected readonly toLocal = computed(() => { const v = this.list.params()['to']; return v ? toLocalInput(v) : ''; });
  protected readonly exportUrl = computed(() => {
    const p = this.list.params();
    return this.api.audit.exportUrl({ eventType: p['eventType'], outcome: p['outcome'], from: p['from'], to: p['to'], q: p['q'], code: p['code'] });
  });
  protected readonly cols: Column<AuditEvent>[] = [
    { id: 'time', label: 'Time' }, { id: 'type', label: 'Event' }, { id: 'outcome', label: 'Outcome' }, { id: 'code', label: 'Code' }, { id: 'actor', label: 'Actor' },
    { id: 'target', label: 'Target' }, { id: 'client', label: 'Client' }, { id: 'ip', label: 'IP address' }, { id: 'x', label: 'Actions', srOnly: true },
  ];

  protected apply(eventType: string, outcome: string, from: string, to: string, q: string, code: string): void {
    const fromIso = fromLocalInput(from);
    const toIso = fromLocalInput(to);
    const c = code.trim().toUpperCase();
    this.rangeError.set(fromIso && toIso && fromIso > toIso ? 'E5001 - "From" must be earlier than "To".' : null);
    this.codeError.set(c && !MESSAGE_CODE.test(c) ? 'E5001 - A message code is one letter (E, W, S or I) and 4 digits, e.g. E2008.' : null);
    if (this.rangeError() || this.codeError()) return;
    this.list.setFilters({ eventType, outcome, from: fromIso, to: toIso, q: q.trim(), code: c });
  }

  protected pretty(details: string): string {
    try { return JSON.stringify(JSON.parse(details), null, 2); } catch { return details; }
  }
}
