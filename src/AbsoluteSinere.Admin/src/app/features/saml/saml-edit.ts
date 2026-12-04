import { computed, ChangeDetectionStrategy, Component, DestroyRef, ElementRef, Injector, afterNextRender, effect, inject, input, signal, viewChild } from '@angular/core';
import { AbstractControl, FormArray, FormControl, FormGroup, NonNullableFormBuilder, ValidationErrors, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { of } from 'rxjs';
import { ApiService, samlMetadataDownloadUrl } from '../../core/api.service';
import { errorLine, toApiError } from '../../core/api-error';
import { daysUntil } from '../../core/format';
import { FormProblem, FormSection, firstInvalidSection, handleSaveError, opt, sectionForServerErrors, validateSection } from '../../core/forms';
import { Loader, loader } from '../../core/loader';
import { applicationLookup, applicationOptions } from '../../core/lookups';
import { ATTRIBUTE_CLAIMS, AttributeClaim, CertificateInfo, NAMEID_FORMATS, SamlSpDetail, SamlSpUpsert } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { ConfirmService, ToastService } from '../../core/ui.services';
import { HasUnsavedChanges } from '../../core/unsaved.guard';
import { absoluteUriValidator, certificateValidator, httpsUrlValidator, normalizeCertificate } from '../../core/validators';
import { Column, SHARED, TabDef } from '../../shared';
import { Stepper } from '../../shared/stepper';

type AcsGroup = FormGroup<{ index: FormControl<number>; url: FormControl<string> }>;
type RuleGroup = FormGroup<{ claim: FormControl<AttributeClaim>; name: FormControl<string> }>;

const SECTIONS: readonly FormSection[] = [
  { id: 'basics', label: 'Basics and ACS', controls: ['applicationId', 'newApplicationName', 'displayName', 'entityId', 'metadataUrl', 'acsEndpoints'] },
  { id: 'certs', label: 'Certificates and signing', controls: ['newCertificates', 'signAssertion', 'signResponse', 'requireSignedAuthnRequests'] },
  { id: 'attrs', label: 'NameID and attributes', controls: ['nameIdFormat', 'assertionLifetimeSeconds', 'attributeRelease', 'includeRoles'] },
];

const DEFAULT_RULES: { claim: AttributeClaim; name: string }[] = [
  { claim: 'email', name: 'email' }, { claim: 'given_name', name: 'firstName' }, { claim: 'family_name', name: 'lastName' },
];

@Component({
  selector: 'app-saml-edit',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED, Stepper],
  templateUrl: './saml-edit.html',
})
export class SamlEditPage implements HasUnsavedChanges {
  private readonly api = inject(ApiService);
  private readonly router = inject(Router);
  private readonly toast = inject(ToastService);
  private readonly confirm = inject(ConfirmService);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly fb = inject(NonNullableFormBuilder);
  protected readonly session = inject(SessionService);

  readonly id = input<string>();
  readonly applicationId = input<string>();
  private readonly injector = inject(Injector);

  protected readonly steps: readonly FormSection[] = [
    { id: 'import', label: 'Import metadata', controls: [], optional: true }, ...SECTIONS, { id: 'review', label: 'Review', controls: [] },
  ];
  protected readonly step = signal(0);
  protected readonly tabs: readonly TabDef[] = [
    ...SECTIONS.map(s => ({ id: s.id, label: s.label })), { id: 'import', label: 'Refresh from metadata' },
  ];
  protected readonly tab = signal('basics');
  private readonly stepper = viewChild(Stepper);
  protected readonly validateStep = (i: number): boolean => {
    const section = this.steps[i];
    if (!section) return true;
    let ok = validateSection(this.form, section, this.host.nativeElement);
    if (section.id === 'certs' && (this.form.errors?.['signing'] || this.form.errors?.['certs'])) { this.form.markAsTouched(); ok = false; }
    return ok;
  };

  protected readonly claims = ATTRIBUTE_CLAIMS;
  protected readonly nameIdFormats = NAMEID_FORMATS;
  protected readonly apps = applicationLookup();
  protected readonly appOptions = computed(() => applicationOptions(this.apps.value(), { allowPlatform: false }));
  protected readonly idp = loader(() => this.api.saml.idp());
  protected readonly sp = new Loader<SamlSpDetail | null>(() => {
    const id = this.id();
    return id ? this.api.saml.get(id) : of(null);
  }, inject(DestroyRef));

  protected readonly saving = signal(false);
  protected readonly formErrors = signal<FormProblem | null>(null);
  protected readonly appMode = signal<'existing' | 'new'>('existing');
  protected readonly existingCerts = signal<CertificateInfo[]>([]);
  protected readonly defaultAcs = signal(0);
  private saved = false;

  // Metadata import
  protected readonly importMode = signal<string>('xml');
  protected readonly importXml = signal('');
  protected readonly importUrl = signal('');
  protected readonly importing = signal(false);
  protected readonly importError = signal<string | null>(null);
  protected readonly imported = signal(false);

  protected readonly form = this.fb.group({
    appMode: this.fb.control<'existing' | 'new'>('existing'),
    applicationId: [''],
    newApplicationName: [''],
    displayName: ['', [Validators.required, Validators.maxLength(200)]],
    entityId: ['', [Validators.required, absoluteUriValidator(), Validators.maxLength(1024)]],
    metadataUrl: ['', httpsUrlValidator()],
    acsEndpoints: this.fb.array<AcsGroup>([]),
    newCertificates: this.fb.array<FormControl<string>>([]),
    requireSignedAuthnRequests: [false],
    signAssertion: [true],
    signResponse: [false],
    nameIdFormat: [NAMEID_FORMATS[0].value, Validators.required],
    attributeRelease: this.fb.array<RuleGroup>([]),
    includeRoles: [false],
    assertionLifetimeSeconds: [300, [Validators.required, Validators.min(60), Validators.max(3600)]],
  }, { validators: [(g: AbstractControl) => this.crossRules(g)] });

  protected readonly certCols: Column<CertificateInfo & { id: string }>[] = [
    { id: 'subject', label: 'Subject' }, { id: 'expires', label: 'Expires' }, { id: 'thumb', label: 'Thumbprint (SHA-1)' }, { id: 'x', label: 'Actions', srOnly: true },
  ];

  constructor() {
    const c = this.form.controls;
    c.appMode.valueChanges.subscribe(m => { this.appMode.set(m); this.applyAppModeRules(); });
    this.applyAppModeRules();
    this.addAcs();
    for (const r of DEFAULT_RULES) this.addRule(r.claim, r.name);
    this.form.markAsPristine();

    effect(() => { this.id(); this.sp.load(); });
    effect(() => { const pre = this.applicationId(); if (pre && !this.id()) c.applicationId.setValue(pre); });
    effect(() => { const s = this.sp.value(); if (s) this.populate(s); });
    effect(() => { if (!this.session.canWrite()) this.form.disable({ emitEvent: false }); });
  }

  hasUnsavedChanges(): boolean { return this.form.dirty && !this.saved; }

  protected get acs(): FormArray<AcsGroup> { return this.form.controls.acsEndpoints; }
  protected get rules(): FormArray<RuleGroup> { return this.form.controls.attributeRelease; }
  protected get newCerts(): FormArray<FormControl<string>> { return this.form.controls.newCertificates; }

  protected certRows(): (CertificateInfo & { id: string })[] { return this.existingCerts().map(c => ({ ...c, id: c.thumbprint })); }
  protected certExpiry(c: CertificateInfo): number | null { return daysUntil(c.notAfter); }

  protected crossError(key: string): string | null {
    const e = this.form.errors?.[key];
    return typeof e === 'string' && (this.form.touched || this.form.dirty) ? e : null;
  }

  private crossRules(g: AbstractControl): ValidationErrors | null {
    const errors: ValidationErrors = {};
    if (g.get('signAssertion')?.value !== true && g.get('signResponse')?.value !== true) {
      errors['signing'] = 'Sign the assertion, the response, or both - unsigned SAML responses are not accepted by service providers and are unsafe.';
    }
    const newCerts = g.get('newCertificates');
    const newCount = newCerts instanceof FormArray ? newCerts.length : 0;
    if (g.get('requireSignedAuthnRequests')?.value === true && newCount + this.existingCerts().length === 0) {
      errors['certs'] = 'Add the service provider\'s signing certificate to verify signed AuthnRequests.';
    }
    return Object.keys(errors).length ? errors : null;
  }

  private applyAppModeRules(): void {
    const c = this.form.controls;
    const isNew = c.appMode.value === 'new';
    c.applicationId.setValidators(!this.id() && !isNew ? [Validators.required] : []);
    c.newApplicationName.setValidators(!this.id() && isNew ? [Validators.required, Validators.maxLength(200)] : []);
    c.applicationId.updateValueAndValidity({ emitEvent: false });
    c.newApplicationName.updateValueAndValidity({ emitEvent: false });
  }

  protected addAcs(url = '', index?: number): void {
    const next = index ?? (this.acs.length ? Math.max(...this.acs.controls.map(a => a.controls.index.value)) + 1 : 0);
    this.acs.push(this.fb.group({
      index: [next, [Validators.required, Validators.min(0), Validators.max(65535)]],
      url: [url, [Validators.required, httpsUrlValidator()]],
    }));
    this.form.markAsDirty();
  }

  protected removeAcs(i: number): void {
    this.acs.removeAt(i);
    if (this.defaultAcs() >= this.acs.length) this.defaultAcs.set(0);
    else if (this.defaultAcs() > i) this.defaultAcs.update(d => d - 1);
    this.form.markAsDirty();
  }

  protected setDefaultAcs(i: number): void { this.defaultAcs.set(i); this.form.markAsDirty(); }

  protected addRule(claim: AttributeClaim = 'email', name = ''): void {
    this.rules.push(this.fb.group({ claim: this.fb.control<AttributeClaim>(claim), name: [name, [Validators.required, Validators.maxLength(256)]] }));
    this.form.markAsDirty();
  }

  protected removeRule(i: number): void { this.rules.removeAt(i); this.form.markAsDirty(); }

  protected addCert(value = ''): void {
    this.newCerts.push(this.fb.control(value, [Validators.required, certificateValidator()]));
    this.form.markAsDirty();
  }

  protected removeNewCert(i: number): void { this.newCerts.removeAt(i); this.form.updateValueAndValidity(); this.form.markAsDirty(); }

  protected removeExistingCert(thumbprint: string): void {
    this.existingCerts.update(list => list.filter(c => c.thumbprint !== thumbprint));
    this.form.updateValueAndValidity();
    this.form.markAsDirty();
  }

  protected onImportInput(e: Event, sink: (v: string) => void): void {
    if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) sink(e.target.value);
  }

  protected importMetadata(): void {
    this.importError.set(null);
    const mode = this.importMode();
    const xml = this.importXml().trim();
    const url = this.importUrl().trim();
    if (mode === 'xml' && !xml) { this.importError.set('E5001 - Paste the service provider metadata XML.'); return; }
    if (mode === 'url') {
      const urlErr = httpsUrlValidator(false)(new FormControl(url));
      if (!url || urlErr) { this.importError.set('E5001 - Enter the absolute https:// URL of the metadata document.'); return; }
    }
    this.importing.set(true);
    this.api.saml.parseMetadata(mode === 'xml' ? { xml } : { url }).subscribe({
      next: draft => {
        this.importing.set(false);
        this.applyDraft(draft, mode === 'url' ? url : undefined);
        this.imported.set(true);
      },
      error: (e: unknown) => { this.importing.set(false); this.importError.set(errorLine(e)); },
    });
  }

  private applyDraft(d: SamlSpUpsert, url: string | undefined): void {
    const c = this.form.controls;
    c.entityId.setValue(d.entityId ?? '');
    if (d.displayName && !c.displayName.value) c.displayName.setValue(d.displayName);
    c.metadataUrl.setValue(d.metadataUrl ?? url ?? c.metadataUrl.value);
    this.acs.clear();
    const endpoints = [...(d.acsEndpoints ?? [])].sort((a, b) => a.index - b.index);
    endpoints.forEach(a => this.addAcs(a.url, a.index));
    if (!endpoints.length) this.addAcs();
    this.defaultAcs.set(Math.max(0, endpoints.findIndex(a => a.isDefault)));
    if (d.signingCertificates?.length) {
      this.existingCerts.set([]);
      this.newCerts.clear();
      d.signingCertificates.forEach(cert => this.addCert(cert));
    }
    c.requireSignedAuthnRequests.setValue(d.requireSignedAuthnRequests ?? c.requireSignedAuthnRequests.value);
    if (d.nameIdFormat && NAMEID_FORMATS.some(f => f.value === d.nameIdFormat)) c.nameIdFormat.setValue(d.nameIdFormat);
    if (d.attributeRelease?.length) {
      this.rules.clear();
      d.attributeRelease.forEach(r => this.addRule(r.claim, r.name));
    }
    this.form.markAsDirty();
    this.form.updateValueAndValidity();
  }

  private populate(s: SamlSpDetail): void {
    const c = this.form.controls;
    c.appMode.setValue('existing');
    c.applicationId.setValue(s.applicationId);
    c.displayName.setValue(s.displayName);
    c.entityId.setValue(s.entityId);
    c.metadataUrl.setValue(s.metadataUrl ?? '');
    this.acs.clear();
    const endpoints = [...s.acsEndpoints].sort((a, b) => a.index - b.index);
    endpoints.forEach(a => this.addAcs(a.url, a.index));
    if (!endpoints.length) this.addAcs();
    this.defaultAcs.set(Math.max(0, endpoints.findIndex(a => a.isDefault)));
    this.existingCerts.set([...s.signingCertificates]);
    this.newCerts.clear();
    c.requireSignedAuthnRequests.setValue(s.requireSignedAuthnRequests);
    c.signAssertion.setValue(s.signAssertion);
    c.signResponse.setValue(s.signResponse);
    c.nameIdFormat.setValue(s.nameIdFormat);
    this.rules.clear();
    s.attributeRelease.forEach(r => this.addRule(r.claim, r.name));
    c.includeRoles.setValue(s.includeRoles);
    c.assertionLifetimeSeconds.setValue(s.assertionLifetimeSeconds);
    this.applyAppModeRules();
    if (!this.session.canWrite()) this.form.disable({ emitEvent: false });
    this.form.markAsPristine();
    this.form.markAsUntouched();
  }

  protected save(): void {
    this.formErrors.set(null);
    if (this.form.invalid) { this.showFirstInvalid(); return; }
    const v = this.form.getRawValue();
    const id = this.id();
    const certs = [
      ...this.existingCerts().map(c => c.base64),
      ...v.newCertificates.map(c => normalizeCertificate(c)).filter((c): c is string => c !== null),
    ];
    const body: SamlSpUpsert = {
      applicationId: id ? this.sp.value()?.applicationId : (v.appMode === 'existing' ? opt(v.applicationId) : undefined),
      newApplicationName: !id && v.appMode === 'new' ? opt(v.newApplicationName) : undefined,
      entityId: v.entityId.trim(),
      displayName: v.displayName.trim(),
      acsEndpoints: v.acsEndpoints.map((a, i) => ({ index: a.index, url: a.url.trim(), isDefault: i === this.defaultAcs() })),
      signingCertificates: [...new Set(certs)],
      requireSignedAuthnRequests: v.requireSignedAuthnRequests,
      signAssertion: v.signAssertion,
      signResponse: v.signResponse,
      nameIdFormat: v.nameIdFormat,
      attributeRelease: v.attributeRelease.map(r => ({ claim: r.claim, name: r.name.trim() })),
      includeRoles: v.includeRoles,
      assertionLifetimeSeconds: v.assertionLifetimeSeconds,
      metadataUrl: opt(v.metadataUrl),
    };
    this.saving.set(true);
    (id ? this.api.saml.update(id, body) : this.api.saml.create(body)).subscribe({
      next: sp => {
        this.saving.set(false);
        this.toast.success(id ? 'S5001' : 'S5002', id ? 'Service provider saved.' : `Service provider ${sp.displayName} created.`);
        if (id) { this.sp.set(sp); } else { this.saved = true; void this.router.navigate(['/saml', sp.id]); }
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
    if (this.id()) this.tab.set(SECTIONS[i].id); else this.stepper()?.goTo(i + 1);
  }

  protected editStep(i: number): void { this.stepper()?.goTo(i); }
  protected cancel(): void { void this.router.navigate(['/saml']); }
  protected nameIdLabel(v: string): string { return NAMEID_FORMATS.find(f => f.value === v)?.label ?? v; }
  protected appName(): string {
    const v = this.form.getRawValue();
    return v.appMode === 'new' ? `${v.newApplicationName} (new)` : (this.apps.value() ?? []).find(a => a.id === v.applicationId)?.name ?? '-';
  }
  protected readonly downloadUrl = samlMetadataDownloadUrl;

  private showFirstInvalid(): void {
    this.form.markAllAsTouched();
    let i = firstInvalidSection(this.form, SECTIONS);
    if (i < 0 && (this.form.errors?.['signing'] || this.form.errors?.['certs'])) i = 1;
    if (i < 0) return;
    this.showSection(i);
    afterNextRender(() => this.host.nativeElement.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus(), { injector: this.injector });
  }

  protected async toggleStatus(s: SamlSpDetail): Promise<void> {
    const enable = s.status !== 'Active';
    if (!enable && !(await this.confirm.confirm({
      title: `Disable ${s.displayName}?`, message: 'The identity provider will refuse SAML sign-in requests from this service provider until it is enabled again.',
      confirmLabel: 'Disable service provider', danger: true,
    }))) return;
    this.api.saml.setEnabled(s.id, enable).subscribe({
      next: () => { this.toast.success(enable ? 'S5004' : 'S5005', `Service provider ${enable ? 'enabled' : 'disabled'}.`); this.sp.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  protected async remove(s: SamlSpDetail): Promise<void> {
    if (!(await this.confirm.confirm({
      title: `Delete ${s.displayName}?`, message: 'The service provider configuration is permanently deleted and SAML sign-in to it stops working. This cannot be undone.',
      confirmLabel: 'Delete service provider', danger: true, requireText: s.displayName,
    }))) return;
    this.api.saml.delete(s.id).subscribe({
      next: () => { this.saved = true; this.toast.success('S5003', 'Service provider deleted.'); void this.router.navigate(['/saml']); },
      error: (e: unknown) => this.toast.error(e),
    });
  }
}
