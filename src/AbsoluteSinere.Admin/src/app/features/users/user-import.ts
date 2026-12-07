import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { Router } from '@angular/router';
import { ApiService } from '../../core/api.service';
import { errorLine } from '../../core/api-error';
import { ImportResult, ImportRow } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { ToastService } from '../../core/ui.services';
import { HasUnsavedChanges } from '../../core/unsaved.guard';
import { Column, SHARED } from '../../shared';
import { StepIndicator } from '../../shared/stepper';

const MAX_BYTES = 1_900_000;

@Component({
  selector: 'app-user-import',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED, StepIndicator],
  template: `
    <app-page-header title="Import users" backLink="/users/app" backLabel="App users"
      description="Create many local users from a CSV file. Existing usernames are skipped; nothing is changed for them." />
    @if (!session.canWrite()) {
      <div class="card state-panel"><app-icon name="lock" [size]="32" /><h2><span class="msg-code">E5003</span> Permission denied</h2><p class="muted">Importing users requires the platform.admin role.</p></div>
    } @else {
      <app-step-indicator label="Import steps" [steps]="steps" [current]="step()" />
      <section class="card mt-4" aria-labelledby="imp-h">
        @switch (step()) {
          @case (0) {
            <h2 id="imp-h">Upload file</h2>
            <p class="muted">Columns: <span class="mono">username</span> (required), <span class="mono">email, displayName, givenName, familyName, userType</span> (AppUser or IdpUser)
              and <span class="mono">roles</span> as <span class="mono">Application name/role name</span>, separated by semicolons. Platform roles cannot be imported.</p>
            <p><a class="btn btn-sm" [href]="templateUrl" download>Download template</a></p>
            <div class="field">
              <label for="imp-file">CSV file (UTF-8)</label>
              <input id="imp-file" class="input" type="file" accept=".csv,text/csv" (change)="readFile($event)" />
            </div>
            <div class="field">
              <label for="imp-text">Or paste CSV</label>
              <textarea id="imp-text" class="textarea mono" rows="8" spellcheck="false" [value]="csv()" (input)="setCsv($event)"></textarea>
            </div>
            <label class="check"><input type="checkbox" [checked]="sendInvites()" (change)="sendInvites.set(!sendInvites())" />
              <span>Invite every new user<br /><span class="small muted">@if (session.emailEnabled()) { Users with an email address get the invite by email. Links for the others appear in the result file. } @else { Links appear in the result file. } Invites are valid 72 hours. Without them, send invites later from each user page.</span></span></label>
            @if (error(); as e) { <p class="error-text" role="alert"><app-icon name="alert" [size]="14" /> {{ e }}</p> }
            <div class="btn-row stepper-actions">
              <button type="button" class="btn btn-primary" (click)="validate()" [disabled]="busy() || !csv().trim()">{{ busy() ? 'Checking...' : 'Check file' }}</button>
              <button type="button" class="btn btn-ghost push-right" (click)="cancel()">Cancel</button>
            </div>
          }
          @case (1) {
            <h2 id="imp-h">Check rows</h2>
            @if (preview(); as p) {
              <p><strong>{{ p.valid }}</strong> to create, <strong>{{ p.skipped }}</strong> already exist, <strong>{{ p.errors }}</strong> with errors (of {{ p.total }}).</p>
              @if (p.errors) {
                <div class="alert alert-warning" role="status"><app-icon name="alert" /><div><strong>Import has errors (E5008)</strong>Rows with errors are not imported. Fix the file and check it again, or import only the valid rows.</div></div>
              }
              <ng-container *ngTemplateOutlet="rowsTable; context: { $implicit: previewRows() }" />
              <div class="btn-row stepper-actions">
                <button type="button" class="btn" (click)="step.set(0)" [disabled]="busy()">Back</button>
                <button type="button" class="btn btn-primary" (click)="run()" [disabled]="busy() || !p.valid">{{ busy() ? 'Importing...' : 'Import ' + p.valid + ' user' + (p.valid === 1 ? '' : 's') }}</button>
                <button type="button" class="btn btn-ghost push-right" (click)="cancel()">Cancel</button>
              </div>
              @if (error(); as e) { <p class="error-text" role="alert"><app-icon name="alert" [size]="14" /> {{ e }}</p> }
            }
          }
          @case (2) {
            <h2 id="imp-h">Results</h2>
            @if (result(); as r) {
              <div class="alert alert-success" role="status"><div><strong>Import finished (S5017)</strong>{{ r.created }} created, {{ r.skipped }} skipped, {{ r.errors }} with errors.</div></div>
              @if (hasLinks()) {
                <div class="alert alert-warning" role="alert"><app-icon name="alert" /><div><strong>Download the invite links now (W5004)</strong>
                  Anyone with a link can set that user's password. The links are not shown again after you leave this page.</div></div>
                <p><button type="button" class="btn btn-primary" (click)="downloadResults()"><app-icon name="download" />Download results with invite links</button></p>
              } @else {
                <p><button type="button" class="btn" (click)="downloadResults()"><app-icon name="download" />Download results</button></p>
              }
              <ng-container *ngTemplateOutlet="rowsTable; context: { $implicit: resultRows() }" />
              <div class="btn-row stepper-actions"><button type="button" class="btn btn-primary" (click)="done()">Done</button></div>
            }
          }
        }
      </section>
    }

    <ng-template #rowsTable let-rows>
      <app-data-table caption="Import rows" [columns]="cols" state="ready" emptyTitle="No rows">
        <ng-template [appRows]="rows" let-r>
          <td class="num">{{ r.row }}</td>
          <td>{{ r.username || '-' }}</td>
          <td><span class="badge" [class.badge-success]="r.status === 'created' || r.status === 'valid'" [class.badge-error]="r.status === 'error'"
            [class.badge-warning]="r.status === 'skipped'">{{ statusLabel(r.status) }}</span></td>
          <td class="small">{{ r.message || (r.inviteUrl ? 'Invite link created' : r.emailed ? 'Invite emailed' : '') }}</td>
        </ng-template>
      </app-data-table>
    </ng-template>`,
})
export class UserImportPage implements HasUnsavedChanges {
  private readonly api = inject(ApiService);
  private readonly router = inject(Router);
  private readonly toast = inject(ToastService);
  protected readonly session = inject(SessionService);
  protected readonly templateUrl = this.api.users.importTemplateUrl();

  protected readonly steps = [{ id: 'upload', label: 'Upload file' }, { id: 'check', label: 'Check rows' }, { id: 'results', label: 'Results' }] as const;
  protected readonly step = signal(0);
  protected readonly csv = signal('');
  protected readonly sendInvites = signal(true);
  protected readonly busy = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly preview = signal<ImportResult | null>(null);
  protected readonly result = signal<ImportResult | null>(null);
  protected readonly hasLinks = computed(() => (this.result()?.rows ?? []).some(r => !!r.inviteUrl));
  protected readonly cols: Column<ImportRow & { id: number }>[] = [
    { id: 'row', label: 'Row' }, { id: 'user', label: 'Username' }, { id: 'status', label: 'Result' }, { id: 'msg', label: 'Details' },
  ];

  hasUnsavedChanges(): boolean { return this.hasLinks() || (!!this.csv().trim() && !this.result()); }

  protected readonly previewRows = computed(() => (this.preview()?.rows ?? []).map(r => ({ ...r, id: r.row })));
  protected readonly resultRows = computed(() => (this.result()?.rows ?? []).map(r => ({ ...r, id: r.row })));

  protected statusLabel(s: ImportRow['status']): string {
    return s === 'valid' ? 'Will be created' : s === 'created' ? 'Created' : s === 'skipped' ? 'Already exists' : 'Error';
  }

  protected setCsv(e: Event): void { if (e.target instanceof HTMLTextAreaElement) this.csv.set(e.target.value); }

  protected readFile(e: Event): void {
    const file = e.target instanceof HTMLInputElement ? e.target.files?.[0] : undefined;
    if (!file) return;
    if (file.size > MAX_BYTES) { this.error.set('The file is larger than 1.9 MB. Split it into smaller files.'); return; }
    this.error.set(null);
    void file.text().then(t => this.csv.set(t));
  }

  protected validate(): void {
    this.error.set(null);
    this.busy.set(true);
    this.api.users.import({ csv: this.csv(), dryRun: true, sendInvites: this.sendInvites() }).subscribe({
      next: r => { this.busy.set(false); this.preview.set(r); this.step.set(1); },
      error: (e: unknown) => { this.busy.set(false); this.error.set(errorLine(e)); },
    });
  }

  protected run(): void {
    this.error.set(null);
    this.busy.set(true);
    this.api.users.import({ csv: this.csv(), dryRun: false, sendInvites: this.sendInvites() }).subscribe({
      next: r => {
        this.busy.set(false);
        this.result.set(r);
        this.step.set(2);
        this.toast.success('S5017', `${r.created} user(s) created.`);
      },
      error: (e: unknown) => { this.busy.set(false); this.error.set(errorLine(e)); },
    });
  }

  /** Results (with invite links) are built in the browser; the links never touch the server again. */
  protected downloadResults(): void {
    const rows = this.result()?.rows ?? [];
    const esc = (v: string | number | undefined): string => {
      let s = String(v ?? '');
      if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
      return `"${s.replace(/"/g, '""')}"`;
    };
    const lines = ['row,username,result,details,inviteUrl', ...rows.map(r => [r.row, r.username, r.status, r.message ?? (r.emailed ? 'Invite emailed' : ''), r.inviteUrl].map(esc).join(','))];
    const url = URL.createObjectURL(new Blob([lines.join('\r\n') + '\r\n'], { type: 'text/csv' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'user-import-results.csv';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  protected cancel(): void { void this.router.navigate(['/users/app']); }

  protected done(): void {
    this.result.set(null);
    this.csv.set('');
    void this.router.navigate(['/users/app']);
  }
}
