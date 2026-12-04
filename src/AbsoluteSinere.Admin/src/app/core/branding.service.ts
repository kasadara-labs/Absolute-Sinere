import { HttpClient } from '@angular/common/http';
import { Injectable, computed, inject, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';

/** Public white-label settings (GET /api/branding). */
export interface Branding {
  productName: string;
  tagline: string;
  signInText: string;
  signInFooter: string;
  securityNotice: string;
  supportUrl?: string | null;
  supportEmail?: string | null;
  primaryColor: string;
  brandColor: string;
  accentColor: string;
  fontFamily?: string | null;
  showPoweredBy: boolean;
  hasLogo: boolean;
  version: string;
  logoUrl: string;
  cssUrl: string;
  updatedAt?: string;
}

export type BrandingUpdate = Omit<Branding, 'hasLogo' | 'version' | 'logoUrl' | 'cssUrl' | 'updatedAt'>;

/** Loads and applies the white-label theme (product name, logo, favicon, generated CSS variables). */
@Injectable({ providedIn: 'root' })
export class BrandingService {
  private readonly http = inject(HttpClient);
  readonly branding = signal<Branding | null>(null);
  readonly productName = computed(() => this.branding()?.productName ?? 'Identity');
  readonly logoUrl = computed(() => this.branding()?.logoUrl ?? '/branding/logo');

  async load(): Promise<void> {
    try {
      this.apply(await firstValueFrom(this.http.get<Branding>('/api/branding')));
    } catch {
      // Defaults from the static stylesheet remain in effect; the portal stays usable.
    }
  }

  apply(b: Branding): void {
    const previous = this.branding()?.productName;
    this.branding.set(b);
    if (previous && previous !== b.productName) document.title = document.title.replace(previous, b.productName);
    const css = document.getElementById('branding-css') as HTMLLinkElement | null;
    if (css && !css.href.endsWith(b.cssUrl)) css.href = b.cssUrl;
    const icon = document.getElementById('favicon') as HTMLLinkElement | null;
    if (icon) icon.href = b.logoUrl;
  }
}
