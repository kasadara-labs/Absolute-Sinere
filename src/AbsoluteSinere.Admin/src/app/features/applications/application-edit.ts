import { ChangeDetectionStrategy, Component, DestroyRef, ElementRef, effect, inject, input, signal } from '@angular/core';
import { NonNullableFormBuilder, Validators } from '@angular/forms';
import { Router } from '@angular/router';
import { ApiService } from '../../core/api.service';
import { toApiError } from '../../core/api-error';
import { FormProblem, handleSaveError, opt, revealErrors } from '../../core/forms';
import { Loader } from '../../core/loader';
import { APPLICATION_KINDS, ApplicationInfo, ApplicationKind, ApplicationUpsert } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { ToastService } from '../../core/ui.services';
import { HasUnsavedChanges } from '../../core/unsaved.guard';
import { SHARED } from '../../shared';
import { EncryptionKeyInput } from '../../shared/encryption-key';
import { encryptionKeyValidator } from '../../core/validators';
import { loader } from '../../core/loader';
import { of } from 'rxjs';

const KIND_HELP: Record<ApplicationKind, string> = {
  Oidc: 'Web, SPA, mobile or native app signing users in with OpenID Connect / OAuth 2.0.',
  Saml: 'SaaS or legacy app using SAML 2.0 Web SSO.',
  Api: 'Protected resource (API) that validates access tokens or API keys; define its audience and scopes.',
  Service: 'Machine-to-machine workload using client credentials or API keys.',
  Platform: 'Built-in platform administration application.',
};

@Component({
  selector: 'app-application-edit',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED, EncryptionKeyInput],
  template: `
    <app-page-header [title]="id() ? 'Edit application' : 'New application'" [backLink]="id() ? ['/applications', id()!] : '/applications'"
      [backLabel]="id() ? 'Back to application' : 'Applications'"
      description="Applications group clients, SAML service providers, roles, permissions and API keys." />

    <app-async [state]="existing.state()" [error]="existing.error()" [hasValue]="!id() || !!existing.value()" what="application" (retry)="existing.load()">
      <form class="card form-card" [formGroup]="form" (ngSubmit)="save()" novalidate>
        <app-form-errors [problem]="formErrors()" />
        <div class="form-grid">
          <app-field label="Name" [required]="true" hint="Shown to administrators and on sign-in screens.">
            <input appControl class="input" formControlName="name" autocomplete="off" maxlength="200" />
          </app-field>
          <app-field label="Kind" [required]="true" [hint]="kindHelp()">
            <select appControl class="select" formControlName="kind">
              @for (k of kinds; track k) { <option [value]="k">{{ k }}</option> }
            </select>
          </app-field>
        </div>
        <app-field label="Description" [optional]="true">
          <textarea appControl class="textarea plain" formControlName="description" rows="3" maxlength="1000"></textarea>
        </app-field>
        <div class="form-grid">
          <app-field label="Owner" [optional]="true" hint="Team or person accountable for this integration.">
            <input appControl class="input" formControlName="owner" autocomplete="off" />
          </app-field>
          <app-field label="Audience" [optional]="true" hint="Resource identifier placed in the access token 'aud' claim (APIs), e.g. https://api.example.com.">
            <input appControl class="input" formControlName="audience" autocomplete="off" spellcheck="false" />
          </app-field>
        </div>
        <label class="check"><input type="checkbox" formControlName="qrLoginEnabled" />
          <span>Allow QR login<br /><span class="small muted">Users can sign in to this application by scanning a QR code with an already signed-in device.</span></span></label>
        @if (kind() === 'Api') {
          <h2 class="mt-6">Access token encryption</h2>
          <app-encryption-key [enabled]="form.controls.accessTokenEncryptionEnabled" [key]="form.controls.accessTokenEncryptionKey"
            [keyInfo]="existing.value()?.accessTokenEncryptionKeyInfo" toggleLabel="Encrypt access tokens for this API (JWE)"
            toggleHint="Access tokens issued for this API's audience are encrypted with the API's public key, so only the API can read their claims."
            [notes]="['Encrypted access tokens cannot be used at the userinfo endpoint. Clients that need user claims must use the ID token or request a separate token for userinfo.']"
            [keyManagement]="settings.value()?.jwe?.keyManagement" [contentEncryption]="settings.value()?.jwe?.contentEncryption" />
        }
        @if (session.canWrite()) {
          <div class="btn-row form-actions">
            <button type="submit" class="btn btn-primary" [disabled]="saving()">{{ saving() ? 'Saving...' : (id() ? 'Save changes' : 'Create application') }}</button>
            <a class="btn" [routerLink]="id() ? ['/applications', id()!] : '/applications'">Cancel</a>
          </div>
        }
      </form>
    </app-async>`,
})
export class ApplicationEditPage implements HasUnsavedChanges {
  private readonly api = inject(ApiService);
  private readonly router = inject(Router);
  private readonly toast = inject(ToastService);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  protected readonly session = inject(SessionService);
  readonly id = input<string>();
  protected readonly kinds = APPLICATION_KINDS;
  protected readonly saving = signal(false);
  protected readonly formErrors = signal<FormProblem | null>(null);
  private saved = false;

  private readonly fb = inject(NonNullableFormBuilder);
  protected readonly form = this.fb.group({
    name: ['', [Validators.required, Validators.maxLength(200)]],
    kind: this.fb.control<ApplicationKind>('Oidc', Validators.required),
    description: ['', Validators.maxLength(1000)],
    owner: [''],
    audience: [''],
    qrLoginEnabled: [false],
    accessTokenEncryptionEnabled: [false],
    accessTokenEncryptionKey: [''],
  });
  protected readonly settings = loader(() => this.api.settings());
  protected readonly kind = signal<ApplicationKind>('Oidc');
  protected kindHelp(): string { return KIND_HELP[this.kind()]; }

  protected readonly existing = new Loader<ApplicationInfo | null>(() => {
    const id = this.id();
    return id ? this.api.applications.get(id) : of(null);
  }, inject(DestroyRef));

  constructor() {
    const c = this.form.controls;
    c.kind.valueChanges.subscribe(k => this.kind.set(k));
    c.accessTokenEncryptionKey.addValidators(encryptionKeyValidator(
      () => c.accessTokenEncryptionEnabled.value && c.kind.value === 'Api', () => !!this.existing.value()?.accessTokenEncryptionKeyInfo));
    c.accessTokenEncryptionEnabled.valueChanges.subscribe(() => c.accessTokenEncryptionKey.updateValueAndValidity());
    c.kind.valueChanges.subscribe(() => c.accessTokenEncryptionKey.updateValueAndValidity());
    effect(() => { this.id(); this.existing.load(); });
    effect(() => {
      const a = this.existing.value();
      if (a) {
        this.form.reset({
          name: a.name, kind: a.kind, description: a.description ?? '', owner: a.owner ?? '', audience: a.audience ?? '', qrLoginEnabled: a.qrLoginEnabled,
          accessTokenEncryptionEnabled: a.accessTokenEncryptionEnabled === true, accessTokenEncryptionKey: '',
        });
        this.kind.set(a.kind);
      }
    });
    effect(() => { if (!this.session.canWrite()) this.form.disable(); });
  }

  hasUnsavedChanges(): boolean { return this.form.dirty && !this.saved; }

  protected save(): void {
    this.formErrors.set(null);
    if (this.form.invalid) { revealErrors(this.form, this.host.nativeElement); return; }
    const v = this.form.getRawValue();
    const body: ApplicationUpsert = {
      name: v.name.trim(), kind: v.kind, description: opt(v.description), owner: opt(v.owner), audience: opt(v.audience), qrLoginEnabled: v.qrLoginEnabled,
      accessTokenEncryptionEnabled: v.kind === 'Api' && v.accessTokenEncryptionEnabled,
      accessTokenEncryptionKey: v.kind === 'Api' ? opt(v.accessTokenEncryptionKey) : undefined,
    };
    const id = this.id();
    this.saving.set(true);
    (id ? this.api.applications.update(id, body) : this.api.applications.create(body)).subscribe({
      next: app => {
        this.saved = true;
        this.toast.success(id ? 'S5001' : 'S5002', id ? 'Application saved.' : `Application ${app.name} created.`);
        void this.router.navigate(['/applications', app.id]);
      },
      error: (e: unknown) => {
        this.saving.set(false);
        this.formErrors.set(handleSaveError(this.form, toApiError(e), this.host.nativeElement));
      },
    });
  }
}
