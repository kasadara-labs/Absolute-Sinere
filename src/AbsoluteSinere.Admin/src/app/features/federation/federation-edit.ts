import { ChangeDetectionStrategy, Component, DestroyRef, ElementRef, Injector, afterNextRender, computed, effect, inject, input, signal, viewChild } from '@angular/core';
import { NonNullableFormBuilder, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { of } from 'rxjs';
import { ApiService } from '../../core/api.service';
import { errorLine, toApiError } from '../../core/api-error';
import { FormProblem, FormSection, firstInvalidSection, handleSaveError, opt, sectionForServerErrors, validateSection } from '../../core/forms';
import { Loader } from '../../core/loader';
import { FederationKind, FederationMapping, FederationProviderInfo, FederationProviderUpsert, FederationTestResult, RoleInfo, USER_TYPE_LABELS, UserType } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { ConfirmService, ToastService } from '../../core/ui.services';
import { HasUnsavedChanges } from '../../core/unsaved.guard';
import { httpsUrlValidator } from '../../core/validators';
import { Column, SHARED, TabDef } from '../../shared';
import { Stepper } from '../../shared/stepper';
import { RolePicker } from '../../shared/pickers';
import { KINDS, KIND_LABELS } from './kinds';

const SECTIONS: readonly FormSection[] = [
  { id: 'type', label: 'Provider type', controls: ['kind'] },
  { id: 'connection', label: 'Connection', controls: ['displayName', 'name', 'authority', 'clientId', 'clientSecret', 'scopes'] },
  { id: 'claims', label: 'Claims and provisioning', controls: ['allowJitProvisioning', 'provisionUserType', 'trustEmailWithoutVerification', 'emailClaim', 'nameClaim', 'groupsClaim'] },
];

@Component({
  selector: 'app-federation-edit',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED, RolePicker, Stepper],
  templateUrl: './federation-edit.html',
})
export class FederationEditPage implements HasUnsavedChanges {
  private readonly api = inject(ApiService);
  private readonly router = inject(Router);
  private readonly toast = inject(ToastService);
  private readonly confirm = inject(ConfirmService);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly fb = inject(NonNullableFormBuilder);
  private readonly destroyRef = inject(DestroyRef);
  protected readonly session = inject(SessionService);
  readonly id = input<string>();
  /** `?created=1` after the create wizard: show the next-steps panel with Test connection. */
  readonly created = input<string>();
  private readonly injector = inject(Injector);

  protected readonly steps: readonly FormSection[] = [...SECTIONS, { id: 'review', label: 'Review', controls: [] }];
  protected readonly step = signal(0);
  protected readonly tabs: readonly TabDef[] = [
    { id: 'connection', label: 'Connection' }, { id: 'claims', label: 'Claims and provisioning' }, { id: 'mappings', label: 'Group to role mappings' },
  ];
  protected readonly tab = signal('connection');
  private readonly stepper = viewChild(Stepper);
  protected readonly userTypeLabels = USER_TYPE_LABELS;
  protected readonly validateStep = (i: number): boolean => {
    const s = this.steps[i];
    return !s || validateSection(this.form, s, this.host.nativeElement);
  };

  protected readonly kinds = KINDS;
  protected readonly saving = signal(false);
  protected readonly formErrors = signal<FormProblem | null>(null);
  protected readonly kind = signal<FederationKind>('entra');
  protected readonly kindInfo = computed(() => KIND_LABELS[this.kind()]);
  protected readonly testing = signal(false);
  protected readonly testResult = signal<FederationTestResult | null>(null);
  private saved = false;

  protected readonly provider = new Loader<FederationProviderInfo | null>(() => {
    const id = this.id();
    return id ? this.api.federation.get(id) : of(null);
  }, this.destroyRef);
  protected readonly mappings = new Loader<FederationMapping[]>(() => {
    const id = this.id();
    return id ? this.api.federation.mappings(id) : of([]);
  }, this.destroyRef);

  protected readonly form = this.fb.group({
    kind: this.fb.control<FederationKind>('entra'),
    name: ['', [Validators.required, Validators.pattern(/^[a-z0-9][a-z0-9-]{1,62}$/)]],
    displayName: ['', [Validators.required, Validators.maxLength(100)]],
    authority: ['', [Validators.required, httpsUrlValidator(false)]],
    clientId: ['', [Validators.required, Validators.maxLength(256)]],
    clientSecret: [''],
    scopes: ['openid profile email', [Validators.required, Validators.pattern(/(^|\s)openid(\s|$)/)]],
    allowJitProvisioning: [true],
    provisionUserType: this.fb.control<UserType>('AppUser'),
    trustEmailWithoutVerification: [false],
    emailClaim: ['email', Validators.required],
    nameClaim: ['name', Validators.required],
    groupsClaim: ['groups'],
  });

  // Group -> role mapping editor
  protected readonly mappingCols: Column<FederationMapping>[] = [
    { id: 'claim', label: 'Group / claim value', sort: m => m.claimValue }, { id: 'role', label: 'Role', sort: m => m.roleName },
    { id: 'app', label: 'Application', sort: m => m.applicationName }, { id: 'x', label: 'Actions', srOnly: true },
  ];
  protected readonly mapClaim = signal('');
  protected readonly mapRole = signal<RoleInfo | null>(null);
  protected readonly mapReset = signal(0);
  protected readonly mapError = signal<string | null>(null);
  protected readonly mapBusy = signal(false);

  constructor() {
    const c = this.form.controls;
    c.kind.valueChanges.subscribe(k => this.kind.set(k));
    effect(() => {
      const id = this.id();
      this.provider.load();
      this.mappings.load();
    });
    effect(() => { const p = this.provider.value(); if (p) this.populate(p); this.syncSecretRule(); });
    // The stored secret is never sent to a different endpoint: changing the authority or client ID requires re-entering it.
    c.authority.valueChanges.subscribe(() => this.syncSecretRule());
    c.clientId.valueChanges.subscribe(() => this.syncSecretRule());
    effect(() => { if (!this.session.canWrite()) this.form.disable({ emitEvent: false }); });
  }

  protected readonly secretRequired = signal(true);

  private syncSecretRule(): void {
    const c = this.form.controls;
    const p = this.provider.value();
    const required = !this.id() || !p
      || c.authority.value.trim().replace(/\/+$/, '') !== p.authority || c.clientId.value.trim() !== p.clientId;
    this.secretRequired.set(required);
    c.clientSecret.setValidators(required ? [Validators.required] : []);
    c.clientSecret.updateValueAndValidity({ emitEvent: false });
  }

  hasUnsavedChanges(): boolean { return this.form.dirty && !this.saved; }

  private populate(p: FederationProviderInfo): void {
    this.form.reset({
      kind: p.kind, name: p.name, displayName: p.displayName, authority: p.authority, clientId: p.clientId, clientSecret: '',
      scopes: p.scopes, allowJitProvisioning: p.allowJitProvisioning, provisionUserType: p.provisionUserType ?? 'AppUser', trustEmailWithoutVerification: p.trustEmailWithoutVerification, emailClaim: p.emailClaim, nameClaim: p.nameClaim, groupsClaim: p.groupsClaim,
    });
    this.kind.set(p.kind);
  }

  protected save(): void {
    this.formErrors.set(null);
    if (this.form.invalid) { this.showFirstInvalid(); return; }
    const v = this.form.getRawValue();
    const body: FederationProviderUpsert = {
      kind: v.kind, name: v.name.trim(), displayName: v.displayName.trim(), authority: v.authority.trim().replace(/\/+$/, ''), clientId: v.clientId.trim(),
      clientSecret: opt(v.clientSecret), scopes: v.scopes.trim().split(/\s+/).join(' '), allowJitProvisioning: v.allowJitProvisioning, provisionUserType: v.provisionUserType, trustEmailWithoutVerification: v.trustEmailWithoutVerification,
      emailClaim: v.emailClaim.trim(), nameClaim: v.nameClaim.trim(), groupsClaim: v.groupsClaim.trim(),
    };
    const id = this.id();
    this.saving.set(true);
    (id ? this.api.federation.update(id, body) : this.api.federation.create(body)).subscribe({
      next: p => {
        this.saving.set(false);
        this.form.controls.clientSecret.reset('');
        if (id) { this.provider.set(p); this.toast.success('S5001', 'External identity provider saved.'); }
        else {
          this.saved = true;
          this.toast.success('S5002', `External identity provider ${p.displayName} created.`);
          void this.router.navigate(['/federation', p.id], { queryParams: { created: 1 } });
        }
      },
      error: (e: unknown) => {
        this.saving.set(false);
        const err = toApiError(e);
        this.showSection(sectionForServerErrors(err, SECTIONS));
        afterNextRender(() => this.formErrors.set(handleSaveError(this.form, err, this.host.nativeElement)), { injector: this.injector });
      },
    });
  }

  protected onSubmit(): void {
    const s = this.stepper();
    if (s && !this.id()) s.next(); else this.save();
  }

  private showSection(i: number): void {
    if (i < 0) return;
    if (this.id()) this.tab.set(SECTIONS[i].id === 'claims' ? 'claims' : 'connection'); else this.stepper()?.goTo(i);
  }

  protected editStep(i: number): void { this.stepper()?.goTo(i); }
  protected cancel(): void { void this.router.navigate(['/federation']); }

  private showFirstInvalid(): void {
    this.form.markAllAsTouched();
    const i = firstInvalidSection(this.form, SECTIONS);
    if (i < 0) return;
    this.showSection(i);
    afterNextRender(() => this.host.nativeElement.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus(), { injector: this.injector });
  }

  /** Failed tests carry E6004 unless the request itself failed with another code. */
  protected testError(error: string | undefined): string {
    const text = error || 'The provider metadata could not be retrieved or validated.';
    return /^[EW]\d{4} - /.test(text) ? text : `E6004 - ${text}`;
  }

  protected test(p: FederationProviderInfo): void {
    this.testing.set(true);
    this.testResult.set(null);
    this.api.federation.test(p.id).subscribe({
      next: r => {
        this.testing.set(false);
        this.testResult.set(r);
        if (r.ok) this.toast.success('S6001', 'Connection test passed.');
      },
      error: (e: unknown) => { this.testing.set(false); this.testResult.set({ ok: false, error: errorLine(e) }); },
    });
  }

  protected async toggleStatus(p: FederationProviderInfo): Promise<void> {
    const enable = p.status !== 'Active';
    if (!enable && !(await this.confirm.confirm({
      title: `Disable ${p.displayName}?`, message: 'Users will no longer see or be able to use this sign-in option. Existing sessions are not ended.',
      confirmLabel: 'Disable provider', danger: true,
    }))) return;
    this.api.federation.setEnabled(p.id, enable).subscribe({
      next: () => { this.toast.success(enable ? 'S5004' : 'S5005', `Provider ${enable ? 'enabled' : 'disabled'}.`); this.provider.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  protected async remove(p: FederationProviderInfo): Promise<void> {
    if (!(await this.confirm.confirm({
      title: `Delete ${p.displayName}?`, message: 'The provider and its group mappings are permanently deleted. Users who only sign in through it will be unable to sign in. This cannot be undone.',
      confirmLabel: 'Delete provider', danger: true, requireText: p.name,
    }))) return;
    this.api.federation.delete(p.id).subscribe({
      next: () => { this.saved = true; this.toast.success('S5003', 'Provider deleted.'); void this.router.navigate(['/federation']); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  protected onMapClaim(e: Event): void { this.mapClaim.set(e.target instanceof HTMLInputElement ? e.target.value : ''); }

  protected addMapping(p: FederationProviderInfo): void {
    const claim = this.mapClaim().trim();
    const role = this.mapRole();
    if (!claim) { this.mapError.set('E5001 - Enter the group ID or claim value to map.'); return; }
    if (!role) { this.mapError.set('E5001 - Select the application role to grant.'); return; }
    this.mapError.set(null);
    this.mapBusy.set(true);
    this.api.federation.addMapping(p.id, { claimValue: claim, roleId: role.id }).subscribe({
      next: () => {
        this.mapBusy.set(false);
        this.mapClaim.set('');
        this.mapRole.set(null);
        this.mapReset.update(n => n + 1);
        this.toast.success('S5002', `Mapping ${claim} -> ${role.name} added.`);
        this.mappings.load();
      },
      error: (e: unknown) => {
        this.mapBusy.set(false);
        this.mapError.set(errorLine(e));
      },
    });
  }

  protected async removeMapping(p: FederationProviderInfo, m: FederationMapping): Promise<void> {
    if (!(await this.confirm.confirm({
      title: 'Remove mapping?', message: `Members of "${m.claimValue}" will no longer receive ${m.roleName} (${m.applicationName}) at their next sign-in.`,
      confirmLabel: 'Remove mapping', danger: true,
    }))) return;
    this.api.federation.deleteMapping(p.id, m.id).subscribe({
      next: () => { this.toast.success('S5003', 'Mapping removed.'); this.mappings.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }
}
