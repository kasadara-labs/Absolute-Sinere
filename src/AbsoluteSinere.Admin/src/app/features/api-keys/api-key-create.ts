import { ChangeDetectionStrategy, Component, ElementRef, Injector, afterNextRender, computed, inject, signal, viewChild } from '@angular/core';
import { NonNullableFormBuilder, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { Observable, map, of, switchMap } from 'rxjs';
import { ApiService } from '../../core/api.service';
import { toApiError } from '../../core/api-error';
import { FormProblem, FormSection, firstInvalidSection, handleSaveError, opt, optInt, sectionForServerErrors, validateSection } from '../../core/forms';
import { loader } from '../../core/loader';
import { applicationLookup, applicationOptions } from '../../core/lookups';
import { ApiKeyCreated } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { ToastService } from '../../core/ui.services';
import { HasUnsavedChanges } from '../../core/unsaved.guard';
import { SHARED } from '../../shared';
import { Stepper } from '../../shared/stepper';

const SECTIONS: readonly FormSection[] = [
  { id: 'principal', label: 'Application and principal', controls: ['name', 'applicationId', 'servicePrincipalId', 'spName', 'spOwner'] },
  { id: 'scopes', label: 'Scopes and expiry', controls: ['expiresInDays'] },
];

@Component({
  selector: 'app-api-key-create',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED, Stepper],
  template: `
    @if (created(); as c) {
      <app-page-header title="API key created" [description]="c.info.name + ' | ' + c.info.servicePrincipalName" />
      <app-secret-reveal [secret]="c.key" label="API key" title="Store the API key" (done)="finish()" />
    } @else {
      <app-page-header title="New API key" backLink="/api-keys" backLabel="API keys"
        description="Issue a key to a service principal for one application. The key is displayed once." />
      @if (!session.canWrite()) {
        <div class="card state-panel"><app-icon name="lock" [size]="32" /><h2><span class="msg-code">E5003</span> Permission denied</h2><p class="muted">Creating API keys requires the platform.admin role.</p></div>
      } @else {
        <form [formGroup]="form" (ngSubmit)="stepper()?.next()" novalidate aria-label="New API key">
          <app-form-errors [problem]="formErrors()" />
          <app-stepper label="Create API key steps" [steps]="steps" [(current)]="step" [validate]="validateStep" finishLabel="Create API key"
            busyLabel="Creating..." [busy]="saving()" (finished)="save()" (cancelled)="cancel()">
            @switch (steps[step()].id) {
              @case ('principal') {
                <div class="form-grid">
                  <app-field label="Name" [required]="true" hint="Describe where it is used, e.g. 'billing-worker production'.">
                    <input appControl class="input" formControlName="name" autocomplete="off" />
                  </app-field>
                  <app-field label="Application" [required]="true" hint="The API this key may call.">
                    <app-typeahead formControlName="applicationId" [options]="appOptions()" placeholder="Search applications" emptyText="No applications match" />
                  </app-field>
                </div>
                <fieldset class="plain-fieldset">
                  <legend class="label">Service principal</legend>
                  <div class="radio-row">
                    <label class="check"><input type="radio" formControlName="spMode" value="existing" /> Use an existing service principal</label>
                    <label class="check"><input type="radio" formControlName="spMode" value="new" /> Create a new service principal</label>
                  </div>
                </fieldset>
                @if (spMode() === 'existing') {
                  <app-field label="Service principal" [required]="true">
                    <app-typeahead formControlName="servicePrincipalId" [options]="spOptions()" placeholder="Search service principals" emptyText="No service principals match" />
                  </app-field>
                  @if (sps.value() && !activeSps().length) { <p class="small muted">No active service principals yet - create one instead.</p> }
                } @else {
                  <div class="form-grid">
                    <app-field label="Service principal name" [required]="true"><input appControl class="input" formControlName="spName" autocomplete="off" /></app-field>
                    <app-field label="Owner" [optional]="true" hint="Accountable team or person."><input appControl class="input" formControlName="spOwner" /></app-field>
                  </div>
                }
              }
              @case ('scopes') {
                <app-field label="Expires after" hint="Shorter lifetimes limit the impact of a leaked key.">
                  <select appControl class="select" formControlName="expiresInDays">
                    <option value="30">30 days</option><option value="90">90 days</option><option value="180">180 days</option>
                    <option value="365">1 year</option><option value="0">Never (not recommended)</option>
                  </select>
                </app-field>
                <fieldset class="plain-fieldset">
                  <legend class="label">Scopes</legend>
                  @if (!appScopes().length) {
                    <p class="muted small">The selected application defines no resource scopes; the key is limited to the application audience.</p>
                  }
                  <div class="check-grid">
                    @for (s of appScopes(); track s.id) {
                      <label class="check"><input type="checkbox" [checked]="scopes().includes(s.name)" (change)="toggleScope(s.name, $event)" />
                        <span><span class="mono">{{ s.name }}</span>@if (s.description) { <br /><span class="small muted">{{ s.description }}</span> }</span></label>
                    }
                  </div>
                </fieldset>
              }
              @case ('review') {
                @let v = form.getRawValue();
                <p class="muted">Check the details. The key is shown once after you choose Create API key.</p>
                <div class="review">
                  <section class="review-section" aria-labelledby="krv-p">
                    <div class="review-head"><h3 id="krv-p">Application and principal</h3><button type="button" class="btn btn-sm btn-ghost" (click)="stepper()?.goTo(0)">Edit<span class="sr-only"> application and principal</span></button></div>
                    <dl class="kv"><dt>Name</dt><dd>{{ v.name }}</dd><dt>Application</dt><dd>{{ appName() }}</dd>
                      <dt>Service principal</dt><dd>{{ spName() }}</dd></dl>
                  </section>
                  <section class="review-section" aria-labelledby="krv-s">
                    <div class="review-head"><h3 id="krv-s">Scopes and expiry</h3><button type="button" class="btn btn-sm btn-ghost" (click)="stepper()?.goTo(1)">Edit<span class="sr-only"> scopes and expiry</span></button></div>
                    <dl class="kv"><dt>Expires</dt><dd>{{ v.expiresInDays === '0' ? 'Never' : 'After ' + v.expiresInDays + ' days' }}</dd>
                      <dt>Scopes</dt><dd><span class="badge-list">@for (s of scopes(); track s) { <span class="badge mono">{{ s }}</span> } @empty { Application audience only }</span></dd></dl>
                  </section>
                </div>
              }
            }
          </app-stepper>
        </form>
      }
    }`,
})
export class ApiKeyCreatePage implements HasUnsavedChanges {
  private readonly api = inject(ApiService);
  private readonly router = inject(Router);
  private readonly toast = inject(ToastService);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly fb = inject(NonNullableFormBuilder);
  protected readonly session = inject(SessionService);

  protected readonly apps = applicationLookup();
  protected readonly sps = loader(() => this.api.servicePrincipals.list());
  protected readonly allScopes = loader(() => this.api.scopes.list());
  protected readonly activeSps = computed(() => (this.sps.value() ?? []).filter(s => s.status === 'Active'));
  protected readonly appOptions = computed(() => applicationOptions(this.apps.value(), { allowPlatform: false }));
  protected readonly spOptions = computed(() => this.activeSps().map(s => ({ id: s.id, label: s.name, detail: s.owner })));
  protected readonly saving = signal(false);
  protected readonly formErrors = signal<FormProblem | null>(null);
  protected readonly created = signal<ApiKeyCreated | null>(null);
  protected readonly scopes = signal<string[]>([]);
  protected readonly spMode = signal<'existing' | 'new'>('existing');
  private readonly appId = signal('');
  private readonly injector = inject(Injector);
  protected readonly steps: readonly FormSection[] = [...SECTIONS, { id: 'review', label: 'Review', controls: [] }];
  protected readonly step = signal(0);
  protected readonly stepper = viewChild(Stepper);
  protected readonly validateStep = (i: number): boolean => {
    const s = this.steps[i];
    return !s || validateSection(this.form, s, this.host.nativeElement);
  };

  protected readonly appScopes = computed(() => (this.allScopes.value() ?? []).filter(s => s.kind === 'Resource' && s.applicationId === this.appId()));

  protected readonly form = this.fb.group({
    name: ['', [Validators.required, Validators.maxLength(200)]],
    applicationId: ['', Validators.required],
    expiresInDays: ['90'],
    spMode: this.fb.control<'existing' | 'new'>('existing'),
    servicePrincipalId: ['', Validators.required],
    spName: [''],
    spOwner: [''],
  });

  constructor() {
    const c = this.form.controls;
    c.applicationId.valueChanges.subscribe(id => { this.appId.set(id); this.scopes.set([]); });
    c.spMode.valueChanges.subscribe(m => {
      this.spMode.set(m);
      c.servicePrincipalId.setValidators(m === 'existing' ? [Validators.required] : []);
      c.spName.setValidators(m === 'new' ? [Validators.required, Validators.maxLength(200)] : []);
      c.servicePrincipalId.updateValueAndValidity();
      c.spName.updateValueAndValidity();
    });
  }

  hasUnsavedChanges(): boolean { return this.form.dirty && !this.created(); }

  protected toggleScope(name: string, e: Event): void {
    const on = e.target instanceof HTMLInputElement && e.target.checked;
    this.scopes.update(list => on ? [...new Set([...list, name])] : list.filter(s => s !== name));
    this.form.markAsDirty();
  }

  protected save(): void {
    this.formErrors.set(null);
    if (this.form.invalid) { this.goToFirstInvalid(); return; }
    const v = this.form.getRawValue();
    const days = optInt(v.expiresInDays);
    this.saving.set(true);
    // Creating the service principal inline is a separate call; if key creation then fails, the SP remains (harmless, reusable).
    const sp$: Observable<string> = v.spMode === 'new'
      ? this.api.servicePrincipals.create({ name: v.spName.trim(), owner: opt(v.spOwner) }).pipe(map(sp => {
          this.form.controls.spMode.setValue('existing');
          this.form.controls.servicePrincipalId.setValue(sp.id);
          this.sps.load();
          return sp.id;
        }))
      : of(v.servicePrincipalId);
    sp$.pipe(switchMap(spId => this.api.apiKeys.create({
      name: v.name.trim(), applicationId: v.applicationId, servicePrincipalId: spId, scopes: this.scopes(), expiresInDays: days && days > 0 ? days : undefined,
    }))).subscribe({
      next: res => { this.saving.set(false); this.created.set(res); this.toast.warning('W5003', 'Copy the API key now - it is shown only once.'); },
      error: (e: unknown) => {
        this.saving.set(false);
        const err = toApiError(e);
        const i = sectionForServerErrors(err, SECTIONS);
        if (i >= 0) this.stepper()?.goTo(i);
        afterNextRender(() => this.formErrors.set(handleSaveError(this.form, err, this.host.nativeElement)), { injector: this.injector });
      },
    });
  }

  private goToFirstInvalid(): void {
    this.form.markAllAsTouched();
    const i = firstInvalidSection(this.form, SECTIONS);
    if (i >= 0) this.stepper()?.goTo(i);
  }

  protected cancel(): void { void this.router.navigate(['/api-keys']); }
  protected appName(): string { return (this.apps.value() ?? []).find(a => a.id === this.form.controls.applicationId.value)?.name ?? '-'; }
  protected spName(): string {
    const v = this.form.getRawValue();
    return v.spMode === 'new' ? `${v.spName} (new)` : (this.sps.value() ?? []).find(s => s.id === v.servicePrincipalId)?.name ?? '-';
  }

  protected finish(): void {
    this.created.set(null);
    this.form.markAsPristine();
    this.toast.success('S5002', 'API key created.');
    void this.router.navigate(['/api-keys']);
  }
}
