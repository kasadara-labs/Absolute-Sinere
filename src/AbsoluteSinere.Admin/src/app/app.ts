import { ChangeDetectionStrategy, Component, DestroyRef, ElementRef, effect, inject, signal, viewChild } from '@angular/core';
import { NavigationEnd, Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { filter } from 'rxjs';
import { LOGIN_URL } from './core/auth.interceptor';
import { MessageCatalog } from './core/messages.service';
import { SessionService } from './core/session.service';
import { BrandingService } from './core/branding.service';
import { ThemePreference, ThemeService } from './core/ui.services';
import { Icon, IconName } from './shared/icon';
import { ConfirmHost, ToastHost } from './shell/hosts';

interface NavItem { path: string; label: string; icon: IconName; }
interface NavGroup { id: string; label: string; description: string; items: NavItem[]; }

/** Navigation by function: relying parties, identity sources, users, sign-in methods, security, platform. */
export const NAV: readonly NavGroup[] = [
  { id: 'overview', label: 'Overview', description: 'Platform health at a glance.', items: [{ path: '/dashboard', label: 'Dashboard', icon: 'dashboard' }] },
  { id: 'apps', label: 'Applications (relying parties)', description: 'Applications and the clients, SAML service providers and API keys that rely on this identity provider.', items: [
    { path: '/applications', label: 'Applications', icon: 'apps' },
    { path: '/clients', label: 'OIDC / OAuth clients', icon: 'client' },
    { path: '/saml', label: 'SAML service providers', icon: 'saml' },
    { path: '/api-keys', label: 'API keys', icon: 'apiKey' },
  ] },
  { id: 'sources', label: 'Identity sources', description: 'Where users authenticate: external identity providers and local accounts.', items: [
    { path: '/federation', label: 'External identity providers', icon: 'federation' },
    { path: '/local-sign-in', label: 'Local sign-in', icon: 'lock' },
  ] },
  { id: 'users', label: 'Users and access', description: 'Platform operators, application users and the roles that grant access.', items: [
    { path: '/users/idp', label: 'IdP users', icon: 'user' },
    { path: '/users/app', label: 'App users', icon: 'users' },
    { path: '/roles', label: 'Roles and permissions', icon: 'roles' },
  ] },
  { id: 'methods', label: 'Sign-in methods', description: 'Additional ways to sign in on devices and browsers.', items: [
    { path: '/device', label: 'Device authorization', icon: 'device' },
    { path: '/qr', label: 'QR login', icon: 'qr' },
  ] },
  { id: 'security', label: 'Security', description: 'Signing keys, sessions, audit trail and message code lookup.', items: [
    { path: '/keys', label: 'Keys and certificates', icon: 'key' },
    { path: '/sessions', label: 'Sessions', icon: 'sessions' },
    { path: '/audit', label: 'Audit log', icon: 'audit' },
    { path: '/messages', label: 'Message codes', icon: 'message' },
  ] },
  { id: 'platform', label: 'Platform', description: 'White-label branding and effective configuration.', items: [
    { path: '/branding', label: 'Branding', icon: 'palette' },
    { path: '/settings', label: 'Settings', icon: 'settings' },
  ] },
];

@Component({
  selector: 'app-root',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [RouterOutlet, RouterLink, RouterLinkActive, Icon, ConfirmHost, ToastHost],
  host: { '(document:keydown.escape)': 'onEscape()' },
  template: `
    <a class="skip-link" href="#main" (click)="skip($event)">Skip to main content</a>
    @switch (session.state()) {
      @case ('loading') {
        <div class="boot" role="status" aria-live="polite"><span class="spinner" aria-hidden="true"></span>Loading admin portal...</div>
      }
      @case ('forbidden') {
        <main id="main" class="boot" tabindex="-1">
          <div class="card boot-card">
            <img [src]="branding.logoUrl()" alt="" width="40" height="40" />
            <h1>Permission denied</h1>
            <p class="muted">You are signed in, but your account does not have an administrator or auditor role for the {{ branding.productName() }} admin portal.</p>
            <div class="btn-row"><a class="btn btn-primary" href="/connect/logout">Sign out</a></div>
          </div>
        </main>
      }
      @case ('error') {
        <main id="main" class="boot" tabindex="-1">
          <div class="card boot-card" role="alert">
            <h1>Admin portal unavailable</h1>
            <p class="muted">{{ session.error()?.userMessage }}</p>
            <div class="btn-row"><button type="button" class="btn btn-primary" (click)="session.load()">Retry</button>
              <a class="btn" [href]="loginUrl">Sign in again</a></div>
          </div>
        </main>
      }
      @case ('ready') {
        <div class="app-shell">
          <header class="app-header">
            <div class="btn-row">
              <button type="button" class="btn btn-ghost nav-toggle" #navToggle [attr.aria-expanded]="navOpen()" aria-controls="app-nav"
                (click)="toggleNav()"><app-icon name="menu" /><span class="sr-only">{{ navOpen() ? 'Close navigation' : 'Open navigation' }}</span></button>
              <a class="brand" routerLink="/dashboard"><img class="brand-logo" [src]="branding.logoUrl()" alt="" width="32" height="32" /><span>{{ branding.productName() }} <span class="brand-sub">Admin</span></span></a>
            </div>
            <div class="user-menu">
              <button type="button" class="btn btn-ghost" #menuBtn [attr.aria-expanded]="menuOpen()" aria-controls="user-menu" (click)="menuOpen.set(!menuOpen())">
                <app-icon name="user" /><span class="user-name">{{ session.me()?.name }}</span><app-icon name="chevronDown" [size]="16" />
              </button>
              @if (menuOpen()) {
                <div class="menu-panel card" id="user-menu" (focusout)="onMenuFocusOut($event)">
                  <p class="mb-0"><strong>{{ session.me()?.name }}</strong></p>
                  <p class="small muted">{{ session.me()?.roles?.join(', ') }}@if (!session.canWrite()) { | read-only }</p>
                  <fieldset class="theme-choice">
                    <legend class="label">Theme</legend>
                    @for (t of themes; track t.value) {
                      <label class="check"><input type="radio" name="theme" [value]="t.value" [checked]="theme.preference() === t.value"
                        (change)="theme.set(t.value)" /> <app-icon [name]="t.icon" [size]="16" /> {{ t.label }}</label>
                    }
                  </fieldset>
                  <a class="btn btn-block" href="/connect/logout"><app-icon name="logout" />Sign out</a>
                </div>
              }
            </div>
          </header>
          <nav id="app-nav" class="app-nav" [class.open]="navOpen()" aria-label="Primary" #navEl [attr.inert]="narrow() && !navOpen() ? '' : null">
            @for (g of nav; track g.id) {
              <div class="nav-group" [id]="'nav-' + g.id">{{ g.label }}</div>
              <span class="sr-only" [id]="'nav-desc-' + g.id">{{ g.description }}</span>
              <ul class="nav-list" [attr.aria-labelledby]="'nav-' + g.id" [attr.aria-describedby]="'nav-desc-' + g.id">
                @for (item of g.items; track item.path) {
                  <li><a [routerLink]="item.path" routerLinkActive="active" ariaCurrentWhenActive="page" (click)="closeNavIfNarrow()">
                    <app-icon [name]="item.icon" />{{ item.label }}</a></li>
                }
              </ul>
            }
          </nav>
          @if (navOpen() && narrow()) { <div class="nav-scrim" (click)="closeNav(true)" aria-hidden="true"></div> }
          <main id="main" class="app-main" tabindex="-1" #main>
            @if (!session.canWrite()) {
              <div class="alert alert-info"><span><span class="msg-code">W5001</span> You have read-only (auditor) access. Changes are disabled.</span></div>
            }
            <router-outlet />
          </main>
        </div>
      }
    }
    <app-confirm-host />
    <app-toast-host />`,
})
export class App {
  protected readonly session = inject(SessionService);
  protected readonly branding = inject(BrandingService);
  protected readonly theme = inject(ThemeService);
  protected readonly nav = NAV;
  protected readonly loginUrl = LOGIN_URL;
  protected readonly navOpen = signal(false);
  protected readonly menuOpen = signal(false);
  protected readonly narrow = signal(false);
  protected readonly themes: { value: ThemePreference; label: string; icon: IconName }[] = [
    { value: 'system', label: 'System', icon: 'settings' },
    { value: 'light', label: 'Light', icon: 'sun' },
    { value: 'dark', label: 'Dark', icon: 'moon' },
  ];
  private readonly main = viewChild<ElementRef<HTMLElement>>('main');
  private readonly navEl = viewChild<ElementRef<HTMLElement>>('navEl');
  private readonly navToggle = viewChild<ElementRef<HTMLButtonElement>>('navToggle');
  private readonly menuBtn = viewChild<ElementRef<HTMLButtonElement>>('menuBtn');

  private readonly catalog = inject(MessageCatalog);

  constructor() {
    this.session.load();
    // Message dictionary is fetched once after sign-in and cached for code titles / resolutions.
    effect(() => { if (this.session.state() === 'ready') this.catalog.ensureLoaded(); });
    const destroyRef = inject(DestroyRef);
    if (typeof window.matchMedia === 'function') {
      const mq = window.matchMedia('(max-width: 1023px)');
      this.narrow.set(mq.matches);
      const onMq = (e: MediaQueryListEvent) => { this.narrow.set(e.matches); if (!e.matches) this.navOpen.set(false); };
      mq.addEventListener('change', onMq);
      destroyRef.onDestroy(() => mq.removeEventListener('change', onMq));
    }

    // Move focus to the page heading after in-app navigation so screen-reader users land on the new content.
    let first = true;
    const sub = inject(Router).events.pipe(filter(e => e instanceof NavigationEnd)).subscribe(() => {
      this.menuOpen.set(false);
      if (first) { first = false; return; }
      setTimeout(() => {
        const h1 = this.main()?.nativeElement.querySelector<HTMLElement>('h1');
        (h1 ?? this.main()?.nativeElement)?.focus({ preventScroll: false });
      });
    });
    destroyRef.onDestroy(() => sub.unsubscribe());
  }

  protected skip(e: Event): void {
    e.preventDefault();
    this.main()?.nativeElement.focus();
  }

  protected toggleNav(): void {
    const open = !this.navOpen();
    this.navOpen.set(open);
    if (open) setTimeout(() => this.navEl()?.nativeElement.querySelector<HTMLElement>('a')?.focus());
  }

  protected closeNav(restoreFocus: boolean): void {
    if (!this.navOpen()) return;
    this.navOpen.set(false);
    if (restoreFocus) this.navToggle()?.nativeElement.focus();
  }

  protected closeNavIfNarrow(): void { if (this.narrow()) this.navOpen.set(false); }

  protected onEscape(): void {
    if (this.menuOpen()) { this.menuOpen.set(false); this.menuBtn()?.nativeElement.focus(); return; }
    if (this.narrow()) this.closeNav(true);
  }

  protected onMenuFocusOut(e: FocusEvent): void {
    const next = e.relatedTarget;
    const host = e.currentTarget;
    if (host instanceof HTMLElement && next instanceof Node && (host.contains(next) || this.menuBtn()?.nativeElement.contains(next))) return;
    if (next !== null) this.menuOpen.set(false);
  }
}
