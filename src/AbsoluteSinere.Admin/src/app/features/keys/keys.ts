import { ChangeDetectionStrategy, Component, ElementRef, computed, inject, signal, viewChild } from '@angular/core';
import { ApiService, samlMetadataDownloadUrl } from '../../core/api.service';
import { toApiError } from '../../core/api-error';
import { daysUntil } from '../../core/format';
import { loader } from '../../core/loader';
import { KeyInfo, KeyUse } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { ConfirmService, ToastService } from '../../core/ui.services';
import { Column, SHARED } from '../../shared';
import { StepDef, StepIndicator } from '../../shared/stepper';

/** Rollover is a guided sequence; the indicator shows where each key type currently is. */
const ROLLOVER_STEPS: readonly StepDef[] = [
  { id: 'create', label: 'Create pending key' },
  { id: 'wait', label: 'Wait for metadata refresh (about 24 hours)' },
  { id: 'activate', label: 'Activate the pending key' },
  { id: 'retire', label: 'Retire the old key' },
];
const ROLLOVER_HELP = [
  'No rollover in progress. Create a pending key to start one; it is published immediately but not used for signing.',
  'The pending key is published. Wait until relying parties have refreshed JWKS / metadata (typically 24 hours) before activating it.',
  'Relying parties have had time to pick up the pending key. Activate it to start signing with it.',
  'The new key is active. Retire the old key (now Retiring) once tokens it signed have expired.',
];
interface RolloverState { use: KeyUse; label: string; current: number; help: string; }

const STATUS_ORDER: Record<string, number> = { Active: 0, Pending: 1, Retiring: 2, Retired: 3 };

@Component({
  selector: 'app-keys',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED, StepIndicator],
  template: `
    <app-page-header title="Keys and certificates" description="Token signing keys (JWKS) and SAML signing certificates. Rotate by creating a pending key, letting relying parties pick it up, then activating it.">
      @if (session.canWrite()) { <button type="button" class="btn btn-primary" (click)="openCreate()"><app-icon name="plus" />New pending key</button> }
    </app-page-header>

    <div class="card mb-4">
      <h2 class="sr-only">Published metadata</h2>
      @if (settings.value(); as s) {
        <dl class="kv mb-0">
          <dt>JWKS (OIDC signing keys)</dt><dd><app-copy-field [value]="s.jwksUrl" label="JWKS URL" /> <a [href]="s.jwksUrl" target="_blank" rel="noopener" class="small">Open<span class="sr-only"> JWKS in a new tab</span></a></dd>
          <dt>SAML IdP metadata</dt><dd><app-copy-field [value]="s.samlMetadataUrl" label="SAML metadata URL" />
            <a [href]="idp.value() ? downloadUrl(idp.value()!) : downloadUrl({ metadataUrl: s.samlMetadataUrl })" download="idp-metadata.xml" class="small">Download XML</a></dd>
        </dl>
      } @else if (settings.error(); as e) { <p class="error-text">Endpoint URLs unavailable: {{ e.userMessage }}</p> }
      @else { <p class="muted" role="status">Loading endpoint URLs...</p> }
    </div>

    <section class="card mb-4" aria-labelledby="rollover-h">
      <h2 id="rollover-h">Key rollover progress</h2>
      <p class="small muted">Rotating a key is a four-step sequence. Pending keys are published before use so relying parties can cache them.</p>
      <div class="grid-2 mb-0">
        @for (r of rollover(); track r.use) {
          <div>
            <h3>{{ r.label }}</h3>
            <app-step-indicator [steps]="rolloverSteps" [current]="r.current" [label]="r.label + ' rollover progress'" />
            <p class="small mt-2">{{ r.help }}</p>
            @if (session.canWrite() && r.current === 0) {
              <button type="button" class="btn btn-sm" (click)="openCreate(r.use)"><app-icon name="plus" [size]="16" />Create pending {{ r.use === 'Saml' ? 'SAML certificate' : 'signing key' }}</button>
            }
          </div>
        }
      </div>
    </section>

    <app-data-table caption="Signing keys and certificates" [columns]="cols" [state]="keys.state()" [error]="keys.error()" (retry)="keys.load()"
      emptyTitle="No keys" emptyText="The server creates signing keys on first start; create a pending key to begin a rollover.">
      <ng-template [appRows]="keys.value() ?? []" let-k>
        <td><app-copy-field [value]="k.kid" label="key ID" /></td>
        <td>{{ k.use === 'Saml' ? 'SAML certificate' : 'Token signing' }}</td>
        <td><app-status [value]="k.status" /></td>
        <td class="mono small">{{ k.algorithm }}</td>
        <td [title]="k.createdAt | isoUtc">{{ k.createdAt | dateTime }}</td>
        <td [title]="k.activatedAt | isoUtc">{{ k.activatedAt | dateTime }}</td>
        <td [title]="k.expiresAt | isoUtc">{{ k.expiresAt | dateTime }}
          @if (k.status !== 'Retired') {
            @if ((days(k) ?? 1) < 0) { <app-status value="Expired" /> }
            @else if ((days(k) ?? 999) <= 30) { <app-status value="Expiring" [label]="days(k) + ' days left'" [tone]="(days(k) ?? 0) < 7 ? 'error' : 'warning'" /> }
          }</td>
        <td class="row-actions">@if (session.canWrite()) {
          @if (k.status === 'Pending') { <button type="button" class="btn btn-sm" (click)="activate(k)">Activate<span class="sr-only"> key {{ k.kid }}</span></button> }
          @if (k.status === 'Active' || k.status === 'Retiring' || k.status === 'Pending') {
            <button type="button" class="btn btn-sm btn-ghost" (click)="retire(k)">Retire<span class="sr-only"> key {{ k.kid }}</span></button>
          }
        }</td>
      </ng-template>
    </app-data-table>

    <dialog class="modal" #createDlg aria-labelledby="new-key-h">
      <form (submit)="$event.preventDefault(); create()">
        <h2 id="new-key-h">New pending key</h2>
        <fieldset class="plain-fieldset">
          <legend class="label">Key use</legend>
          <label class="check"><input type="radio" name="use" value="Signing" [checked]="newUse() === 'Signing'" (change)="newUse.set('Signing')" />
            <span>Token signing key<br /><span class="small muted">Signs ID tokens and JWT access tokens; published in JWKS.</span></span></label>
          <label class="check"><input type="radio" name="use" value="Saml" [checked]="newUse() === 'Saml'" (change)="newUse.set('Saml')" />
            <span>SAML signing certificate<br /><span class="small muted">Signs SAML assertions/responses; published in IdP metadata.</span></span></label>
        </fieldset>
        <div class="btn-row dialog-actions">
          <button type="button" class="btn" (click)="createDlg.close()">Cancel</button>
          <button type="submit" class="btn btn-primary" [disabled]="busy()">{{ busy() ? 'Creating...' : 'Create pending key' }}</button>
        </div>
      </form>
    </dialog>`,
})
export class KeysPage {
  private readonly api = inject(ApiService);
  private readonly toast = inject(ToastService);
  private readonly confirm = inject(ConfirmService);
  protected readonly session = inject(SessionService);
  protected readonly keys = loader(() => this.api.keys.list());
  protected readonly settings = loader(() => this.api.settings());
  protected readonly idp = loader(() => this.api.saml.idp());
  protected readonly downloadUrl = samlMetadataDownloadUrl;
  protected readonly rolloverSteps = ROLLOVER_STEPS;
  protected readonly rollover = computed<RolloverState[]>(() => {
    const keys = this.keys.value() ?? [];
    const uses: { use: KeyUse; label: string }[] = [{ use: 'Signing', label: 'Token signing key' }, { use: 'Saml', label: 'SAML signing certificate' }];
    return uses.map(({ use, label }) => {
      const mine = keys.filter(k => k.use === use);
      const pending = mine.find(k => k.status === 'Pending');
      let current = 0;
      if (pending) current = Date.now() - new Date(pending.createdAt).getTime() < 86_400_000 ? 1 : 2;
      else if (mine.some(k => k.status === 'Retiring')) current = 3;
      return { use, label, current, help: ROLLOVER_HELP[current] };
    });
  });
  protected readonly newUse = signal<KeyUse>('Signing');
  protected readonly busy = signal(false);
  private readonly createDlg = viewChild.required<ElementRef<HTMLDialogElement>>('createDlg');

  protected readonly cols: Column<KeyInfo>[] = [
    { id: 'kid', label: 'Key ID', sort: k => k.kid }, { id: 'use', label: 'Use', sort: k => k.use },
    { id: 'status', label: 'Status', sort: k => STATUS_ORDER[k.status] ?? 9 }, { id: 'alg', label: 'Algorithm' },
    { id: 'created', label: 'Created', sort: k => k.createdAt }, { id: 'activated', label: 'Activated', sort: k => k.activatedAt },
    { id: 'expires', label: 'Expires', sort: k => k.expiresAt }, { id: 'x', label: 'Actions', srOnly: true },
  ];

  protected days(k: KeyInfo): number | null { return daysUntil(k.expiresAt); }

  protected openCreate(use: KeyUse = 'Signing'): void { this.newUse.set(use); this.createDlg().nativeElement.showModal(); }

  protected create(): void {
    this.busy.set(true);
    this.api.keys.create(this.newUse()).subscribe({
      next: k => { this.busy.set(false); this.createDlg().nativeElement.close(); this.toast.success('S5002', `Pending key ${k.kid} created and published.`); this.keys.load(); },
      error: (e: unknown) => { this.busy.set(false); this.toast.error(e); },
    });
  }

  protected async activate(k: KeyInfo): Promise<void> {
    if (!(await this.confirm.confirm({
      title: `Activate key ${k.kid}?`,
      message: `New ${k.use === 'Saml' ? 'SAML responses' : 'tokens'} will be signed with this key and the current active key moves to Retiring. Relying parties that have not refreshed metadata since the key was published may fail validation.`,
      confirmLabel: 'Activate key', danger: true,
    }))) return;
    this.api.keys.activate(k.id).subscribe({
      next: () => { this.toast.success('S5008', `Key ${k.kid} activated.`); this.keys.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  protected async retire(k: KeyInfo): Promise<void> {
    if (!(await this.confirm.confirm({
      title: `Retire key ${k.kid}?`,
      message: k.status === 'Active'
        ? 'This is an ACTIVE key. Make sure another key is active first, otherwise signing will fail. Tokens it signed stop validating once it is removed from metadata.'
        : 'The key stops being published once retired. Tokens or assertions it signed will no longer validate.',
      confirmLabel: 'Retire key', danger: true, requireText: k.status === 'Active' ? k.kid : undefined,
    }))) return;
    this.api.keys.retire(k.id).subscribe({
      next: () => { this.toast.success('S5009', `Key ${k.kid} retired.`); this.keys.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }
}
