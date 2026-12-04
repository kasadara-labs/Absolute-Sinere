import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { App } from './app';
import { NAVIGATE_TO, authInterceptor } from './core/auth.interceptor';

describe('App shell', () => {
  let http: HttpTestingController;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [App],
      providers: [
        provideRouter([]),
        provideHttpClient(withInterceptors([authInterceptor])),
        provideHttpClientTesting(),
        { provide: NAVIGATE_TO, useValue: vi.fn() },
      ],
    }).compileComponents();
    http = TestBed.inject(HttpTestingController);
  });

  it('renders the shell with navigation and hides write-only hints for admins', async () => {
    const fixture = TestBed.createComponent(App);
    http.expectOne('/api/admin/me').flush({ userId: 'u1', name: 'Ada Admin', roles: ['platform.admin'], canWrite: true, issuer: 'https://id.example.com' });
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('.skip-link')?.getAttribute('href')).toBe('#main');
    expect(el.querySelector('main#main')).not.toBeNull();
    const groups = Array.from(el.querySelectorAll('nav .nav-group')).map(g => g.textContent?.trim());
    expect(groups).toEqual(['Overview', 'Applications (relying parties)', 'Identity sources', 'Users and access', 'Sign-in methods', 'Security', 'Platform']);
    const nav = el.querySelector('nav[aria-label="Primary"]')?.textContent ?? '';
    for (const label of ['External identity providers', 'IdP users', 'App users', 'Keys and certificates', 'Message codes', 'Local sign-in']) expect(nav).toContain(label);
    expect(el.querySelector('nav ul')?.getAttribute('aria-describedby')).toBe('nav-desc-overview');
    expect(el.querySelector('.user-name')?.textContent).toContain('Ada Admin');
    expect(el.textContent).not.toContain('read-only (auditor) access');
  });

  it('shows the read-only notice for auditors', async () => {
    const fixture = TestBed.createComponent(App);
    http.expectOne('/api/admin/me').flush({ userId: 'u2', name: 'Audrey', roles: ['platform.auditor'], canWrite: false, issuer: 'x' });
    await fixture.whenStable();
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('read-only (auditor) access');
  });

  it('shows an in-app permission denied state on 403', async () => {
    const fixture = TestBed.createComponent(App);
    http.expectOne('/api/admin/me').flush({ title: 'Forbidden' }, { status: 403, statusText: 'Forbidden' });
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('h1')?.textContent).toContain('Permission denied');
    expect(el.querySelector('a[href="/connect/logout"]')).not.toBeNull();
    expect(el.querySelector('nav')).toBeNull();
  });
});
