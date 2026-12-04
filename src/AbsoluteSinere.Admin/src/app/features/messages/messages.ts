import { ChangeDetectionStrategy, Component, computed, effect, inject, input, signal } from '@angular/core';
import { MessageCatalog } from '../../core/messages.service';
import { MessageInfo, MessageSeverity } from '../../core/models';
import { Column, SHARED } from '../../shared';

type Tone = 'success' | 'warning' | 'error' | 'info';
const SEVERITY_TONE: Record<MessageSeverity, Tone> = { Error: 'error', Warning: 'warning', Success: 'success', Info: 'info' };
const SEVERITIES: readonly MessageSeverity[] = ['Error', 'Warning', 'Success', 'Info'];

/** Searchable message dictionary: look up a code a user reported and jump to its audit occurrences. */
@Component({
  selector: 'app-messages',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <app-page-header title="Message codes"
      description="Every error, warning and confirmation shows a code (for example E1004). Look up a code a user reported to see what it means and how to resolve it." />

    <form class="toolbar" role="search" aria-label="Filter message codes" (submit)="$event.preventDefault()">
      <label class="sr-only" for="m-q">Search codes</label>
      <input id="m-q" class="input" type="search" placeholder="Code or words, e.g. E1004 or expired" [value]="query()" (input)="onQuery($event)" />
      <label class="sr-only" for="m-sev">Severity</label>
      <select id="m-sev" class="select" [value]="severity()" (change)="onSeverity($event)">
        <option value="">All severities</option>
        @for (s of severities; track s) { <option [value]="s" [selected]="s === severity()">{{ s }}</option> }
      </select>
      <label class="sr-only" for="m-area">Area</label>
      <select id="m-area" class="select" [value]="area()" (change)="onArea($event)">
        <option value="">All areas</option>
        @for (a of areas(); track a) { <option [value]="a" [selected]="a === area()">{{ a }}</option> }
      </select>
      @if (hasFilters()) { <button type="button" class="btn btn-ghost" (click)="clear()">Clear filters</button> }
      <span class="small muted num" aria-live="polite">{{ rows().length }} of {{ all().length }} codes</span>
    </form>

    <app-data-table caption="Message codes" [columns]="cols" [state]="state()" [error]="catalog.error() ?? undefined" [hasFilters]="hasFilters()"
      emptyTitle="No message codes" emptyText="The message dictionary is empty." (clearFilters)="clear()" (retry)="catalog.ensureLoaded(true)">
      <ng-template [appRows]="rows()" let-m>
        <td class="mono nowrap"><strong>{{ m.code }}</strong></td>
        <td><app-status [value]="m.severity" [tone]="tone(m.severity)" /></td>
        <td>{{ m.area }}</td>
        <td><strong>{{ m.title }}</strong><div class="small">{{ m.message }}</div></td>
        <td class="small">{{ m.resolution || '-' }}</td>
        <td class="row-actions"><a class="btn btn-sm" routerLink="/audit" [queryParams]="{ code: m.code }">Find occurrences<span class="sr-only"> of {{ m.code }} in the audit log</span></a></td>
      </ng-template>
    </app-data-table>`,
})
export class MessagesPage {
  protected readonly catalog = inject(MessageCatalog);
  /** `?q=` deep link (e.g. from an audit event). */
  readonly q = input<string>();

  protected readonly severities = SEVERITIES;
  protected readonly query = signal('');
  protected readonly severity = signal('');
  protected readonly area = signal('');

  protected readonly all = computed<(MessageInfo & { id: string })[]>(() => (this.catalog.messages() ?? []).map(m => ({ ...m, id: m.code })));
  protected readonly areas = computed(() => [...new Set(this.all().map(m => m.area))].sort());
  protected readonly state = computed(() => this.catalog.messages() ? 'ready' as const : this.catalog.error() ? 'error' as const : 'loading' as const);
  protected readonly hasFilters = computed(() => !!(this.query().trim() || this.severity() || this.area()));
  protected readonly rows = computed(() => {
    const q = this.query().trim().toLowerCase();
    const sev = this.severity();
    const area = this.area();
    return this.all().filter(m =>
      (!sev || m.severity === sev) && (!area || m.area === area) &&
      (!q || m.code.toLowerCase().includes(q) || m.title.toLowerCase().includes(q) || m.message.toLowerCase().includes(q) || (m.resolution ?? '').toLowerCase().includes(q)));
  });

  protected readonly cols: Column<MessageInfo & { id: string }>[] = [
    { id: 'code', label: 'Code', sort: m => m.code }, { id: 'sev', label: 'Severity', sort: m => m.severity }, { id: 'area', label: 'Area', sort: m => m.area },
    { id: 'title', label: 'Title and message', sort: m => m.title }, { id: 'res', label: 'Resolution' }, { id: 'x', label: 'Actions', srOnly: true },
  ];

  constructor() {
    this.catalog.ensureLoaded();
    effect(() => { const q = this.q(); if (q) this.query.set(q); });
  }

  protected tone(s: MessageSeverity): Tone { return SEVERITY_TONE[s] ?? 'info'; }
  protected onQuery(e: Event): void { this.query.set(e.target instanceof HTMLInputElement ? e.target.value : ''); }
  protected onSeverity(e: Event): void { this.severity.set(e.target instanceof HTMLSelectElement ? e.target.value : ''); }
  protected onArea(e: Event): void { this.area.set(e.target instanceof HTMLSelectElement ? e.target.value : ''); }
  protected clear(): void { this.query.set(''); this.severity.set(''); this.area.set(''); }
}
