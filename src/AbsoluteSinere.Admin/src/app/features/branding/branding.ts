import { HttpClient } from '@angular/common/http';
import { ChangeDetectionStrategy, Component, ElementRef, computed, effect, inject, signal } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { NonNullableFormBuilder, ReactiveFormsModule, Validators } from '@angular/forms';
import { API_BASE } from '../../core/api.service';
import { errorLine, toApiError } from '../../core/api-error';
import { Branding, BrandingService, BrandingUpdate } from '../../core/branding.service';
import { FormProblem, handleSaveError, opt, revealErrors } from '../../core/forms';
import { SessionService } from '../../core/session.service';
import { ConfirmService, ToastService } from '../../core/ui.services';
import { HasUnsavedChanges } from '../../core/unsaved.guard';
import { SHARED } from '../../shared';

const HEX = /^#[0-9A-Fa-f]{6}$/;

/** Relative luminance (WCAG 2.x) for choosing readable preview text colours. */
function luminance(hex: string): number {
  if (!HEX.test(hex)) return 0;
  const c = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255).map(v => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
const onColor = (hex: string): string => ((1.05 / (luminance(hex) + 0.05)) >= ((luminance(hex) + 0.05) / 0.0562) ? '#FFFFFF' : '#0B1220');

@Component({
  selector: 'app-branding',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED, ReactiveFormsModule],
  styles: [`
    .color-field { display: flex; gap: var(--space-2); align-items: center; }
    .color-field input[type=color] { width: 44px; height: var(--control-height); padding: 2px; border: 1px solid var(--color-border); border-radius: var(--radius-md); background: var(--color-surface); flex: none; }
    .preview { display: grid; grid-template-columns: minmax(0, 1fr); border-radius: var(--radius-lg); overflow: hidden; border: 1px solid var(--color-border-subtle); min-height: 260px; }
    .preview-aside { padding: var(--space-6); display: flex; flex-direction: column; justify-content: space-between; gap: var(--space-4); }
    .preview-aside h3 { font-size: 18px; margin: 0 0 var(--space-2); }
    .preview-aside p { font-size: 13px; margin: 0; opacity: .85; }
    .preview-main { background: var(--color-background); display: flex; align-items: center; justify-content: center; padding: var(--space-6); }
    .preview-card { background: var(--color-surface); border: 1px solid var(--color-border-subtle); border-radius: var(--radius-lg); padding: var(--space-5); width: 100%; max-width: 280px; }
    .preview-btn { display: block; width: 100%; border: 0; border-radius: var(--radius-md); padding: var(--space-2); font-weight: 600; margin: var(--space-3) 0; }
    .logo-box { display: flex; align-items: center; gap: var(--space-4); flex-wrap: wrap; }
    .logo-box img { width: 64px; height: 64px; object-fit: contain; border: 1px solid var(--color-border-subtle); border-radius: var(--radius-md); padding: var(--space-2); background: var(--color-surface); }
    @media (max-width: 720px) { .preview { grid-template-columns: minmax(0, 1fr); } }
  `],
  template: `
    <app-page-header title="Branding" description="White-label every user-facing page and this portal: product name, logo, colours, wording and support links." />
    @if (loadError()) { <div class="alert alert-error" role="alert"><span>{{ loadError() }}</span></div> }
    <div class="layout-aside">
      <form class="card form-card" [formGroup]="form" (ngSubmit)="save()" novalidate>
        <app-form-errors [problem]="formErrors()" />
        <h2>Identity</h2>
        <div class="form-grid">
          <app-field label="Product name" [required]="true" hint="Replaces the product name in titles, headers, sign-in and sign-out pages.">
            <input appControl class="input" formControlName="productName" maxlength="60" autocomplete="off" />
          </app-field>
          <app-field label="Font family" [optional]="true" hint="Must be installed on users' devices; falls back to the system font.">
            <input appControl class="input" formControlName="fontFamily" maxlength="40" placeholder="Noto Sans" autocomplete="off" />
          </app-field>
        </div>

        <h2 class="mt-6">Logo</h2>
        <div class="logo-box mb-4">
          <img [src]="logoPreview()" alt="Current logo" />
          @if (session.canWrite()) {
            <label class="btn">Upload logo
              <input class="sr-only" type="file" accept="image/png,image/jpeg,image/webp,image/svg+xml" (change)="upload($event)" [disabled]="busy()" />
            </label>
            @if (current()?.hasLogo) { <button type="button" class="btn btn-ghost" (click)="removeLogo()" [disabled]="busy()">Use default logo</button> }
          }
          <p class="small muted mb-0">PNG, JPEG, WebP or SVG, up to 256 KB. Square images work best. SVGs with scripts or external references are rejected.</p>
        </div>

        <h2 class="mt-6">Colours</h2>
        <p class="small muted">Text colours on buttons, links and the sign-in panel are adjusted automatically to keep WCAG AA contrast.</p>
        <div class="form-grid">
          <app-field label="Primary (buttons, links)" [required]="true">
            <div class="color-field"><input type="color" [formControl]="form.controls.primaryColor" aria-label="Pick primary colour" />
              <input appControl class="input mono" formControlName="primaryColor" maxlength="7" spellcheck="false" /></div>
          </app-field>
          <app-field label="Brand surface (sign-in panel, navigation)" [required]="true">
            <div class="color-field"><input type="color" [formControl]="form.controls.brandColor" aria-label="Pick brand surface colour" />
              <input appControl class="input mono" formControlName="brandColor" maxlength="7" spellcheck="false" /></div>
          </app-field>
          <app-field label="Accent (highlights)" [required]="true">
            <div class="color-field"><input type="color" [formControl]="form.controls.accentColor" aria-label="Pick accent colour" />
              <input appControl class="input mono" formControlName="accentColor" maxlength="7" spellcheck="false" /></div>
          </app-field>
        </div>

        <h2 class="mt-6">Sign-in page wording</h2>
        <app-field label="Headline" [optional]="true"><input appControl class="input" formControlName="tagline" maxlength="120" /></app-field>
        <app-field label="Introduction" [optional]="true"><textarea appControl class="textarea plain" formControlName="signInText" rows="2" maxlength="300"></textarea></app-field>
        <app-field label="Panel footer" [optional]="true"><input appControl class="input" formControlName="signInFooter" maxlength="120" /></app-field>
        <app-field label="Security notice" [optional]="true" hint="Shown under every sign-in, approval and device page.">
          <input appControl class="input" formControlName="securityNotice" maxlength="200" />
        </app-field>

        <h2 class="mt-6">Support</h2>
        <div class="form-grid">
          <app-field label="Help URL" [optional]="true" hint="https only."><input appControl class="input" type="url" formControlName="supportUrl" maxlength="300" spellcheck="false" /></app-field>
          <app-field label="Support email" [optional]="true"><input appControl class="input" type="email" formControlName="supportEmail" maxlength="200" spellcheck="false" /></app-field>
        </div>

        @if (session.canWrite()) {
          <div class="btn-row form-actions">
            <button type="submit" class="btn btn-primary" [disabled]="busy()">{{ busy() ? 'Saving...' : 'Save branding' }}</button>
            <button type="button" class="btn btn-ghost" (click)="reset()" [disabled]="busy()">Reset to defaults</button>
          </div>
        }
      </form>

      <aside class="card" aria-labelledby="preview-h">
        <div class="card-header"><h2 id="preview-h">Preview</h2><a class="small" href="/login" target="_blank" rel="noopener">Open sign-in page</a></div>
        <div class="preview" aria-hidden="true" [style.font-family]="previewFont()">
          <div class="preview-aside" [style.background]="value().brandColor" [style.color]="onBrand()">
            <span class="brand"><img [src]="logoPreview()" alt="" width="28" height="28" /> {{ value().productName || 'Product name' }}</span>
            <div><h3>{{ value().tagline }}</h3><p>{{ value().signInText }}</p></div>
            <p>{{ value().signInFooter }}</p>
          </div>
          <div class="preview-main">
            <div class="preview-card">
              <strong>Sign in</strong>
              <button type="button" tabindex="-1" class="preview-btn" [style.background]="value().primaryColor" [style.color]="onPrimary()">Continue</button>
              <span class="small" [style.color]="value().primaryColor">Need help?</span>
              <p class="small muted mb-0 mt-2">{{ value().securityNotice }}</p>
            </div>
          </div>
        </div>
        <p class="small muted mt-4 mb-0">The preview approximates colours; saved branding applies to every page within a minute (immediately on this server).</p>
      </aside>
    </div>`,
})
export class BrandingPage implements HasUnsavedChanges {
  private readonly http = inject(HttpClient);
  private readonly brandingService = inject(BrandingService);
  private readonly toast = inject(ToastService);
  private readonly confirm = inject(ConfirmService);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  protected readonly session = inject(SessionService);
  protected readonly busy = signal(false);
  protected readonly formErrors = signal<FormProblem | null>(null);
  protected readonly loadError = signal<string | null>(null);
  protected readonly current = signal<Branding | null>(null);

  private readonly fb = inject(NonNullableFormBuilder);
  protected readonly form = this.fb.group({
    productName: ['', [Validators.required, Validators.maxLength(60)]],
    tagline: ['', Validators.maxLength(120)],
    signInText: ['', Validators.maxLength(300)],
    signInFooter: ['', Validators.maxLength(120)],
    securityNotice: ['', Validators.maxLength(200)],
    supportUrl: ['', Validators.pattern(/^https:\/\/\S+$/)],
    supportEmail: ['', Validators.email],
    primaryColor: ['#2563EB', [Validators.required, Validators.pattern(HEX)]],
    brandColor: ['#102A56', [Validators.required, Validators.pattern(HEX)]],
    accentColor: ['#38BDF8', [Validators.required, Validators.pattern(HEX)]],
    fontFamily: ['', Validators.pattern(/^[A-Za-z0-9][A-Za-z0-9 -]{0,39}$/)],
  });
  protected readonly value = toSignal(this.form.valueChanges, { initialValue: this.form.getRawValue() });
  protected readonly onPrimary = computed(() => onColor(this.value().primaryColor ?? '#2563EB'));
  protected readonly onBrand = computed(() => onColor(this.value().brandColor ?? '#102A56'));
  protected readonly previewFont = computed(() => {
    const f = (this.value().fontFamily ?? '').trim();
    return /^[A-Za-z0-9][A-Za-z0-9 -]{0,39}$/.test(f) ? `"${f}", system-ui, sans-serif` : null;
  });
  protected readonly logoPreview = computed(() => this.current()?.logoUrl ?? this.brandingService.logoUrl());
  private saved = false;

  constructor() {
    this.loadSettings();
    effect(() => { if (!this.session.canWrite()) this.form.disable(); });
  }

  hasUnsavedChanges(): boolean { return this.form.dirty && !this.saved; }

  private loadSettings(): void {
    this.http.get<Branding>(`${API_BASE}/branding`).subscribe({
      next: b => this.fill(b),
      error: (e: unknown) => this.loadError.set(errorLine(e)),
    });
  }

  private fill(b: Branding): void {
    this.current.set(b);
    this.form.reset({
      productName: b.productName, tagline: b.tagline, signInText: b.signInText, signInFooter: b.signInFooter, securityNotice: b.securityNotice,
      supportUrl: b.supportUrl ?? '', supportEmail: b.supportEmail ?? '', primaryColor: b.primaryColor.toUpperCase(),
      brandColor: b.brandColor.toUpperCase(), accentColor: b.accentColor.toUpperCase(), fontFamily: b.fontFamily ?? '',
    });
    this.brandingService.apply(b);
  }

  protected save(): void {
    this.formErrors.set(null);
    if (this.form.invalid) { revealErrors(this.form, this.host.nativeElement); return; }
    const v = this.form.getRawValue();
    const body: BrandingUpdate = {
      productName: v.productName.trim(), tagline: v.tagline.trim(), signInText: v.signInText.trim(), signInFooter: v.signInFooter.trim(),
      securityNotice: v.securityNotice.trim(), supportUrl: opt(v.supportUrl) ?? null, supportEmail: opt(v.supportEmail) ?? null,
      primaryColor: v.primaryColor.toUpperCase(), brandColor: v.brandColor.toUpperCase(), accentColor: v.accentColor.toUpperCase(),
      fontFamily: opt(v.fontFamily) ?? null, showPoweredBy: false,
    };
    this.busy.set(true);
    this.http.put<Branding>(`${API_BASE}/branding`, body).subscribe({
      next: b => { this.busy.set(false); this.saved = true; this.fill(b); this.toast.success('S5001', 'Branding saved.'); },
      error: (e: unknown) => { this.busy.set(false); this.formErrors.set(handleSaveError(this.form, toApiError(e), this.host.nativeElement)); },
    });
  }

  protected upload(event: Event): void {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    if (file.size > 256 * 1024) { this.toast.error('The logo must be 256 KB or smaller.'); return; }
    const data = new FormData();
    data.append('file', file, file.name);
    this.busy.set(true);
    this.http.post<Branding>(`${API_BASE}/branding/logo`, data).subscribe({
      next: b => { this.busy.set(false); this.current.set(b); this.brandingService.apply(b); this.toast.success('S5001', 'Logo updated.'); },
      error: (e: unknown) => { this.busy.set(false); const err = toApiError(e); this.toast.error(Object.values(err.fieldErrors).flat()[0] ?? err.userMessage); },
    });
  }

  protected removeLogo(): void {
    this.busy.set(true);
    this.http.delete<Branding>(`${API_BASE}/branding/logo`).subscribe({
      next: b => { this.busy.set(false); this.current.set(b); this.brandingService.apply(b); this.toast.success('S5001', 'Default logo restored.'); },
      error: (e: unknown) => { this.busy.set(false); this.toast.error(e); },
    });
  }

  protected async reset(): Promise<void> {
    if (!(await this.confirm.confirm({
      title: 'Reset branding?', message: 'The product name, wording, colours, font, support links and logo return to the defaults on every page.',
      confirmLabel: 'Reset branding', danger: true,
    }))) return;
    this.busy.set(true);
    this.http.post<Branding>(`${API_BASE}/branding/reset`, {}).subscribe({
      next: b => { this.busy.set(false); this.fill(b); this.toast.success('S5001', 'Branding reset to defaults.'); },
      error: (e: unknown) => { this.busy.set(false); this.toast.error(e); },
    });
  }
}
