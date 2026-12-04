import { ChangeDetectionStrategy, Component, DestroyRef, ElementRef, afterNextRender, computed, effect, inject, Injector, input, signal, viewChild } from '@angular/core';
import { AbstractControl, NonNullableFormBuilder, ValidationErrors, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { of } from 'rxjs';
import { ApiService } from '../../core/api.service';
import { toApiError } from '../../core/api-error';
import { daysUntil } from '../../core/format';
import { FormProblem, FormSection, firstInvalidSection, handleSaveError, opt, optInt, sectionForServerErrors, validateSection } from '../../core/forms';
import { Loader, loader } from '../../core/loader';
import { applicationLookup, applicationOptions } from '../../core/lookups';
import {
  ClientDetail, ClientIntegration, ClientType, ClientUpsert, GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS, GRANT_DEVICE_CODE,
  GRANT_REFRESH_TOKEN, ScopeInfo, SecretInfo,
} from '../../core/models';
import { SessionService } from '../../core/session.service';
import { ConfirmService, ToastService } from '../../core/ui.services';
import { HasUnsavedChanges } from '../../core/unsaved.guard';
import { encryptionKeyValidator, redirectUriListValidator, splitLines } from '../../core/validators';
import { Column, SHARED, TabDef } from '../../shared';
import { EncryptionKeyInput } from '../../shared/encryption-key';
import { Stepper } from '../../shared/stepper';
import { GRANTS, GRANT_LABELS } from './grants';

type GrantKey = 'authCode' | 'refresh' | 'clientCredentials' | 'deviceCode';
const GRANT_KEYS: Record<GrantKey, string> = {
  authCode: GRANT_AUTHORIZATION_CODE, refresh: GRANT_REFRESH_TOKEN, clientCredentials: GRANT_CLIENT_CREDENTIALS, deviceCode: GRANT_DEVICE_CODE,
};
const GRANT_KEY_LIST: readonly GrantKey[] = ['authCode', 'refresh', 'clientCredentials', 'deviceCode'];
const KEY_FOR_GRANT: Readonly<Record<string, GrantKey>> = {
  [GRANT_AUTHORIZATION_CODE]: 'authCode', [GRANT_REFRESH_TOKEN]: 'refresh', [GRANT_CLIENT_CREDENTIALS]: 'clientCredentials', [GRANT_DEVICE_CODE]: 'deviceCode',
};

/** Form sections shared by the create wizard (steps) and the edit page (tabs). */
const SECTIONS: readonly FormSection[] = [
  { id: 'app', label: 'Application', controls: ['applicationId', 'newApplicationName', 'clientId', 'displayName'] },
  { id: 'type', label: 'Type and grants', controls: ['clientType', 'grants', 'deviceCodeTrusted', 'requirePkce'] },
  { id: 'uris', label: 'Redirect URIs', controls: ['redirectUris', 'postLogoutRedirectUris'] },
  { id: 'scopes', label: 'Scopes', controls: ['allowedScopes', 'includeRolesInTokens'] },
  { id: 'tokens', label: 'Tokens and encryption', controls: ['accessTokenLifetimeSeconds', 'refreshTokenLifetimeSeconds', 'refreshTokenIdleSeconds', 'idTokenEncryptionEnabled', 'idTokenEncryptionKey'] },
];
const REVIEW: FormSection = { id: 'review', label: 'Review', controls: [] };

interface ScopeGroup { label: string; scopes: ScopeInfo[]; }

@Component({
  selector: 'app-client-edit',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED, Stepper, EncryptionKeyInput],
  templateUrl: './client-edit.html',
})
export class ClientEditPage implements HasUnsavedChanges {
  private readonly api = inject(ApiService);
  private readonly router = inject(Router);
  private readonly toast = inject(ToastService);
  private readonly confirm = inject(ConfirmService);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly fb = inject(NonNullableFormBuilder);
  private readonly destroyRef = inject(DestroyRef);
  private readonly injector = inject(Injector);
  protected readonly session = inject(SessionService);

  /** Route param (`clients/:id`); undefined on `clients/new`. */
  readonly id = input<string>();
  /** Optional `?applicationId=` prefill from the application detail page. */
  readonly applicationId = input<string>();

  protected readonly grants = GRANTS;
  protected readonly grantKeys = KEY_FOR_GRANT;
  protected readonly steps: readonly FormSection[] = [...SECTIONS, REVIEW];
  protected readonly step = signal(0);
  protected readonly tabs: readonly TabDef[] = [
    ...SECTIONS.map(s => ({ id: s.id, label: s.id === 'app' ? 'General' : s.label })),
    { id: 'secrets', label: 'Secrets' }, { id: 'integration', label: 'Integration' },
  ];
  protected readonly tab = signal('app');
  private readonly stepper = viewChild(Stepper);

  protected readonly saving = signal(false);
  protected readonly formErrors = signal<FormProblem | null>(null);
  protected readonly created = signal<{ client: ClientDetail; secret: string } | null>(null);
  protected readonly scopeFilter = signal('');
  private saved = false;

  protected readonly apps = applicationLookup();
  protected readonly appOptions = computed(() => applicationOptions(this.apps.value(), { allowPlatform: false }));
  protected readonly scopes = loader(() => this.api.scopes.list());
  protected readonly settings = loader(() => this.api.settings());
  protected readonly client = new Loader<ClientDetail | null>(() => {
    const id = this.id();
    return id ? this.api.clients.get(id) : of(null);
  }, this.destroyRef);
  protected readonly integration = new Loader<ClientIntegration | null>(() => {
    const id = this.id();
    return id ? this.api.clients.integration(id) : of(null);
  }, this.destroyRef);

  protected readonly form = this.fb.group({
    appMode: this.fb.control<'existing' | 'new'>('existing'),
    applicationId: [''],
    newApplicationName: ['', Validators.maxLength(200)],
    clientId: ['', [Validators.maxLength(200), Validators.pattern(/^[A-Za-z0-9._~-]*$/)]],
    displayName: ['', [Validators.required, Validators.maxLength(200)]],
    clientType: this.fb.control<ClientType>('Confidential'),
    grants: this.fb.group({ authCode: [true], refresh: [true], clientCredentials: [false], deviceCode: [false] },
      { validators: (g: AbstractControl) => this.grantsRequired(g) }),
    redirectUris: ['', [redirectUriListValidator(), (c: AbstractControl<string>) => this.redirectRequired(c)]],
    postLogoutRedirectUris: ['', redirectUriListValidator()],
    allowedScopes: this.fb.control<string[]>(['openid', 'profile', 'email']),
    requirePkce: [true],
    includeRolesInTokens: [false],
    accessTokenLifetimeSeconds: this.fb.control<number | null>(null, [Validators.min(60), Validators.max(86400)]),
    refreshTokenLifetimeSeconds: this.fb.control<number | null>(null, [Validators.min(300), Validators.max(31_536_000)]),
    refreshTokenIdleSeconds: this.fb.control<number | null>(null, [Validators.min(300), Validators.max(31_536_000)]),
    idTokenEncryptionEnabled: [false],
    idTokenEncryptionKey: [''],
    deviceCodeTrusted: [false],
  });

  // Signals mirroring form state that drives conditional UI.
  protected readonly clientType = signal<ClientType>('Confidential');
  protected readonly appMode = signal<'existing' | 'new'>('existing');
  protected readonly grantState = signal({ authCode: true, refresh: true, clientCredentials: false, deviceCode: false });
  protected readonly selectedScopes = signal<string[]>(['openid', 'profile', 'email']);

  protected readonly scopeGroups = computed<ScopeGroup[]>(() => {
    const filter = this.scopeFilter().trim().toLowerCase();
    const all = (this.scopes.value() ?? []).filter(s => !filter || s.name.toLowerCase().includes(filter) || (s.description ?? '').toLowerCase().includes(filter));
    const groups: ScopeGroup[] = [{ label: 'Identity scopes', scopes: all.filter(s => s.kind === 'Identity') }];
    const byApp = new Map<string, ScopeInfo[]>();
    for (const s of all.filter(x => x.kind === 'Resource')) {
      const key = s.applicationName ?? 'Other APIs';
      byApp.set(key, [...(byApp.get(key) ?? []), s]);
    }
    for (const [label, scopes] of byApp) groups.push({ label: `API: ${label}`, scopes });
    return groups.filter(g => g.scopes.length);
  });
  /** Scopes on the client that are not in the catalogue (kept, flagged - never silently dropped). */
  protected readonly unknownScopes = computed(() => {
    const known = new Set((this.scopes.value() ?? []).map(s => s.name));
    return this.scopes.value() ? this.selectedScopes().filter(s => !known.has(s)) : [];
  });

  protected readonly secretCols: Column<SecretInfo>[] = [
    { id: 'hint', label: 'Secret' }, { id: 'desc', label: 'Description' }, { id: 'created', label: 'Created' },
    { id: 'expires', label: 'Expires' }, { id: 'used', label: 'Last used' }, { id: 'state', label: 'State' }, { id: 'x', label: 'Actions', srOnly: true },
  ];

  // New-secret dialog state
  private readonly secretDlg = viewChild<ElementRef<HTMLDialogElement>>('secretDlg');
  protected readonly newSecretDesc = signal('');
  protected readonly newSecretDays = signal('180');
  protected readonly creatingSecret = signal(false);
  protected readonly revealedSecret = signal<string | null>(null);

  /** Bound for the stepper's per-step validation. */
  protected readonly validateStep = (index: number): boolean => {
    const section = this.steps[index];
    return !section || validateSection(this.form, section, this.host.nativeElement);
  };

  constructor() {
    const c = this.form.controls;
    c.clientType.valueChanges.subscribe(t => { this.clientType.set(t); this.applyTypeRules(); });
    c.appMode.valueChanges.subscribe(m => { this.appMode.set(m); this.applyAppModeRules(); });
    c.grants.valueChanges.subscribe(() => {
      this.grantState.set(c.grants.getRawValue());
      c.redirectUris.updateValueAndValidity({ emitEvent: false });
    });
    c.allowedScopes.valueChanges.subscribe(s => this.selectedScopes.set(s));
    c.idTokenEncryptionKey.addValidators(encryptionKeyValidator(
      () => c.idTokenEncryptionEnabled.value, () => !!this.client.value()?.idTokenEncryptionKeyInfo));
    c.idTokenEncryptionEnabled.valueChanges.subscribe(() => c.idTokenEncryptionKey.updateValueAndValidity());
    this.applyAppModeRules();

    effect(() => { this.id(); this.client.load(); this.integration.load(); });
    effect(() => {
      const pre = this.applicationId();
      if (pre && !this.id()) c.applicationId.setValue(pre);
    });
    effect(() => { const cl = this.client.value(); if (cl) this.populate(cl); });
    effect(() => { if (!this.session.canWrite()) this.form.disable({ emitEvent: false }); });
  }

  hasUnsavedChanges(): boolean { return this.form.dirty && !this.saved && !this.created(); }

  protected grantError(): string | null {
    const g = this.form.controls.grants;
    if (!(g.touched || g.dirty)) return null;
    if (g.errors?.['required']) return 'Select at least one grant type.';
    return typeof g.errors?.['server'] === 'string' ? g.errors['server'] : null;
  }

  protected grantLabel(g: string): string { return GRANT_LABELS[g]?.label ?? g; }
  protected appName(): string {
    const v = this.form.getRawValue();
    if (this.id()) return this.client.value()?.applicationName ?? '';
    return v.appMode === 'new' ? `${v.newApplicationName} (new)` : (this.apps.value() ?? []).find(a => a.id === v.applicationId)?.name ?? '-';
  }
  protected selectedGrantLabels(): string[] {
    const g = this.form.controls.grants.getRawValue();
    return GRANT_KEY_LIST.filter(k => g[k]).map(k => this.grantLabel(GRANT_KEYS[k]));
  }
  protected lines(v: string): string[] { return splitLines(v); }

  protected isScopeSelected(name: string): boolean { return this.selectedScopes().includes(name); }

  protected toggleScope(name: string, checked: boolean): void {
    const ctrl = this.form.controls.allowedScopes;
    const next = checked ? [...new Set([...ctrl.value, name])] : ctrl.value.filter(s => s !== name);
    ctrl.setValue(next);
    ctrl.markAsDirty();
  }

  protected onScopeChange(name: string, e: Event): void {
    if (e.target instanceof HTMLInputElement) this.toggleScope(name, e.target.checked);
  }

  protected onScopeFilter(e: Event): void { this.scopeFilter.set(e.target instanceof HTMLInputElement ? e.target.value : ''); }

  protected defaultHint(seconds: number | undefined): string {
    return seconds ? `Blank = platform default (${this.durationText(seconds)}).` : 'Blank = platform default.';
  }

  private durationText(s: number): string {
    if (s % 86400 === 0) return `${s / 86400} day(s)`;
    if (s % 3600 === 0) return `${s / 3600} hour(s)`;
    if (s % 60 === 0) return `${s / 60} minute(s)`;
    return `${s} seconds`;
  }

  private redirectRequired(c: AbstractControl<string>): ValidationErrors | null {
    const authCode = c.parent?.get('grants.authCode')?.value === true;
    return authCode && splitLines(c.value).length === 0 ? { redirectUris: 'At least one redirect URI is required for the authorization code grant.' } : null;
  }

  private grantsRequired(g: AbstractControl): ValidationErrors | null {
    const keys: GrantKey[] = [...GRANT_KEY_LIST];
    return keys.some(k => g.get(k)?.value === true) ? null : { required: true };
  }

  private applyTypeRules(): void {
    if (!this.session.canWrite()) return;
    const c = this.form.controls;
    const isPublic = c.clientType.value === 'Public';
    const cc = c.grants.controls.clientCredentials;
    if (isPublic) {
      cc.setValue(false); cc.disable();
      c.requirePkce.setValue(true); c.requirePkce.disable();
    } else {
      cc.enable(); c.requirePkce.enable();
    }
    this.grantState.set(c.grants.getRawValue());
  }

  private applyAppModeRules(): void {
    const c = this.form.controls;
    const isNew = c.appMode.value === 'new';
    c.applicationId.setValidators(!this.id() && !isNew ? [Validators.required] : []);
    c.newApplicationName.setValidators(!this.id() && isNew ? [Validators.required, Validators.maxLength(200)] : [Validators.maxLength(200)]);
    c.applicationId.updateValueAndValidity({ emitEvent: false });
    c.newApplicationName.updateValueAndValidity({ emitEvent: false });
  }

  private populate(cl: ClientDetail): void {
    const has = (g: string) => cl.allowedGrantTypes.includes(g);
    this.form.reset({
      appMode: 'existing',
      applicationId: cl.applicationId,
      newApplicationName: '',
      clientId: cl.clientId,
      displayName: cl.displayName,
      clientType: cl.clientType,
      grants: { authCode: has(GRANT_AUTHORIZATION_CODE), refresh: has(GRANT_REFRESH_TOKEN), clientCredentials: has(GRANT_CLIENT_CREDENTIALS), deviceCode: has(GRANT_DEVICE_CODE) },
      redirectUris: cl.redirectUris.join('\n'),
      postLogoutRedirectUris: cl.postLogoutRedirectUris.join('\n'),
      allowedScopes: [...cl.allowedScopes],
      requirePkce: cl.requirePkce,
      includeRolesInTokens: cl.includeRolesInTokens,
      accessTokenLifetimeSeconds: cl.accessTokenLifetimeSeconds ?? null,
      refreshTokenLifetimeSeconds: cl.refreshTokenLifetimeSeconds ?? null,
      refreshTokenIdleSeconds: cl.refreshTokenIdleSeconds ?? null,
      idTokenEncryptionEnabled: cl.idTokenEncryptionEnabled === true,
      idTokenEncryptionKey: '',
      deviceCodeTrusted: cl.deviceCodeTrusted,
    });
    this.form.controls.clientId.disable({ emitEvent: false });
    this.applyAppModeRules();
    this.applyTypeRules();
    this.form.markAsPristine();
  }

  /** Enter in a wizard field advances the wizard instead of submitting early. */
  protected onSubmit(): void {
    const s = this.stepper();
    if (s && !this.id()) s.next(); else this.save();
  }

  protected save(): void {
    this.formErrors.set(null);
    if (this.form.invalid) { this.showFirstInvalid(); return; }
    const v = this.form.getRawValue();
    const id = this.id();
    const existing = this.client.value();
    const isPublic = v.clientType === 'Public';
    const allowedGrantTypes = GRANT_KEY_LIST
      .filter(k => v.grants[k] && !(isPublic && k === 'clientCredentials'))
      .map(k => GRANT_KEYS[k]);
    const body: ClientUpsert = {
      applicationId: id ? existing?.applicationId : (v.appMode === 'existing' ? opt(v.applicationId) : undefined),
      newApplicationName: !id && v.appMode === 'new' ? opt(v.newApplicationName) : undefined,
      clientId: id ? undefined : opt(v.clientId),
      displayName: v.displayName.trim(),
      clientType: v.clientType,
      allowedGrantTypes,
      redirectUris: splitLines(v.redirectUris),
      postLogoutRedirectUris: splitLines(v.postLogoutRedirectUris),
      allowedScopes: v.allowedScopes,
      requirePkce: isPublic ? true : v.requirePkce,
      includeRolesInTokens: v.includeRolesInTokens,
      accessTokenLifetimeSeconds: optInt(v.accessTokenLifetimeSeconds),
      refreshTokenLifetimeSeconds: optInt(v.refreshTokenLifetimeSeconds),
      refreshTokenIdleSeconds: optInt(v.refreshTokenIdleSeconds),
      idTokenEncryptionEnabled: v.idTokenEncryptionEnabled,
      idTokenEncryptionKey: opt(v.idTokenEncryptionKey),
      deviceCodeTrusted: v.grants.deviceCode ? v.deviceCodeTrusted : false,
    };
    this.saving.set(true);
    const aliases = { allowedGrantTypes: 'grants', idTokenEncryptionJwk: 'idTokenEncryptionKey' };
    const fail = (e: unknown): void => {
      this.saving.set(false);
      const err = toApiError(e);
      // Show the owning step/tab first, then attach the server errors to its (now rendered) controls.
      this.showSection(sectionForServerErrors(err, SECTIONS, aliases));
      afterNextRender(() => this.formErrors.set(handleSaveError(this.form, err, this.host.nativeElement, aliases)), { injector: this.injector });
    };
    if (id) {
      this.api.clients.update(id, body).subscribe({
        next: cl => { this.saving.set(false); this.client.set(cl); this.toast.success('S5001', 'Client saved.'); },
        error: fail,
      });
    } else {
      this.api.clients.create(body).subscribe({
        next: res => {
          this.saving.set(false);
          this.saved = true;
          if (res.secret) {
            this.created.set({ client: res.client, secret: res.secret });
          } else {
            this.toast.success('S5002', `Client ${res.client.displayName} created.`);
            void this.router.navigate(['/clients', res.client.id]);
          }
        },
        error: fail,
      });
    }
  }

  /** Brings the step / tab holding the first invalid control into view. */
  private showFirstInvalid(): void {
    this.form.markAllAsTouched();
    const i = firstInvalidSection(this.form, SECTIONS);
    if (i < 0) return;
    this.showSection(i);
    afterNextRender(() => this.host.nativeElement.querySelector<HTMLElement>('[aria-invalid="true"], .ng-invalid:not(form):not(div)')?.focus(), { injector: this.injector });
  }

  private showSection(i: number): void {
    if (i < 0) return;
    if (this.id()) this.tab.set(SECTIONS[i].id); else this.stepper()?.goTo(i);
  }

  protected editStep(index: number): void { this.stepper()?.goTo(index); }

  protected cancel(): void { void this.router.navigate(['/clients']); }

  protected finishCreate(): void {
    const c = this.created();
    this.created.set(null);
    if (c) void this.router.navigate(['/clients', c.client.id]);
  }

  // ---- Status / delete ----
  protected async toggleStatus(cl: ClientDetail): Promise<void> {
    const enable = cl.status !== 'Active';
    if (!enable && !(await this.confirm.confirm({
      title: `Disable ${cl.displayName}?`, message: 'Token requests from this client will be refused. Existing access tokens remain valid until they expire.',
      confirmLabel: 'Disable client', danger: true,
    }))) return;
    this.api.clients.setEnabled(cl.id, enable).subscribe({
      next: () => { this.toast.success(enable ? 'S5004' : 'S5005', `Client ${enable ? 'enabled' : 'disabled'}.`); this.client.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  protected async remove(cl: ClientDetail): Promise<void> {
    if (!(await this.confirm.confirm({
      title: `Delete ${cl.displayName}?`, message: `Client ${cl.clientId} and all its secrets will be permanently deleted. Applications using it will stop working. This cannot be undone.`,
      confirmLabel: 'Delete client', danger: true, requireText: cl.clientId,
    }))) return;
    this.api.clients.delete(cl.id).subscribe({
      next: () => { this.saved = true; this.toast.success('S5003', 'Client deleted.'); void this.router.navigate(['/clients']); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  // ---- Secrets ----
  protected secretState(s: SecretInfo): string {
    if (s.revokedAt) return 'Revoked';
    const d = daysUntil(s.expiresAt);
    if (d !== null && d < 0) return 'Expired';
    if (d !== null && d <= 30) return 'Expiring';
    return 'Active';
  }

  protected openSecretDialog(): void {
    this.newSecretDesc.set('');
    this.newSecretDays.set('180');
    this.secretDlg()?.nativeElement.showModal();
  }

  protected onInput(target: EventTarget | null, sink: (v: string) => void): void {
    if (target instanceof HTMLInputElement || target instanceof HTMLSelectElement) sink(target.value);
  }

  protected createSecret(cl: ClientDetail): void {
    this.creatingSecret.set(true);
    const days = optInt(this.newSecretDays());
    this.api.clients.createSecret(cl.id, { description: opt(this.newSecretDesc()), expiresInDays: days && days > 0 ? days : undefined }).subscribe({
      next: res => {
        this.creatingSecret.set(false);
        this.secretDlg()?.nativeElement.close();
        this.revealedSecret.set(res.secret);
        this.toast.success('S5006', 'Client secret created. Copy it now - it is shown only once.');
        this.client.load();
      },
      error: (e: unknown) => { this.creatingSecret.set(false); this.toast.error(e); },
    });
  }

  protected async revokeSecret(cl: ClientDetail, s: SecretInfo): Promise<void> {
    if (!(await this.confirm.confirm({
      title: `Revoke secret ending ${s.hint}?`, message: 'Any deployment still using this secret will fail to authenticate immediately. Make sure a replacement secret is deployed first.',
      confirmLabel: 'Revoke secret', danger: true,
    }))) return;
    this.api.clients.revokeSecret(cl.id, s.id).subscribe({
      next: () => { this.toast.success('S5007', 'Secret revoked.'); this.client.load(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }
}
