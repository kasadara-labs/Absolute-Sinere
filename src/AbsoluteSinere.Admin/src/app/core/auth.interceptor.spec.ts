import { HttpClient, provideHttpClient, withInterceptors, withXsrfConfiguration } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { ApiService } from './api.service';
import { LOGIN_URL, NAVIGATE_TO, authInterceptor } from './auth.interceptor';

describe('authInterceptor + ApiService', () => {
  let http: HttpTestingController;
  let api: ApiService;
  let navigate: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    navigate = vi.fn();
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(withXsrfConfiguration({ cookieName: 'XSRF-TOKEN', headerName: 'X-XSRF-TOKEN' }), withInterceptors([authInterceptor])),
        provideHttpClientTesting(),
        { provide: NAVIGATE_TO, useValue: navigate },
      ],
    });
    http = TestBed.inject(HttpTestingController);
    api = TestBed.inject(ApiService);
  });

  afterEach(() => http.verify());

  it('redirects to the server sign-in page on 401', () => {
    let failed = false;
    api.me().subscribe({ error: () => (failed = true) });
    http.expectOne('/api/admin/me').flush(null, { status: 401, statusText: 'Unauthorized' });
    expect(navigate).toHaveBeenCalledWith(LOGIN_URL);
    expect(LOGIN_URL).toBe('/login?returnUrl=%2Fadmin%2F');
    expect(failed).toBe(true);
  });

  it('does not redirect on 403 (in-app permission denied instead)', () => {
    api.dashboard().subscribe({ error: () => undefined });
    http.expectOne('/api/admin/dashboard').flush(null, { status: 403, statusText: 'Forbidden' });
    expect(navigate).not.toHaveBeenCalled();
  });

  it('omits empty query parameters and encodes path segments', () => {
    api.applications.list({ q: '', kind: 'Oidc', page: 2, pageSize: 25, owner: undefined }).subscribe();
    const req = http.expectOne(r => r.url === '/api/admin/applications');
    expect(req.request.params.keys().sort()).toEqual(['kind', 'page', 'pageSize']);
    req.flush({ items: [], total: 0, page: 2, pageSize: 25 });

    api.clients.get('a/b').subscribe();
    http.expectOne('/api/admin/clients/a%2Fb').flush({});
  });

  it('builds the CSV export URL with the same filters', () => {
    expect(api.audit.exportUrl({ outcome: 'failure', q: 'a b', eventType: '' })).toBe('/api/admin/audit/export?outcome=failure&q=a%20b');
  });

  it('uses PUT/POST/DELETE verbs from the contract', () => {
    TestBed.inject(HttpClient);
    api.roles.setPermissions('r1', ['p1']).subscribe();
    const put = http.expectOne('/api/admin/roles/r1/permissions');
    expect(put.request.method).toBe('PUT');
    expect(put.request.body).toEqual({ permissionIds: ['p1'] });
    put.flush({});

    api.apiKeys.rotate('k1', { revokeOldAfterMinutes: 60 }).subscribe();
    const post = http.expectOne('/api/admin/api-keys/k1/rotate');
    expect(post.request.method).toBe('POST');
    post.flush({});

    api.clients.delete('c1').subscribe();
    const del = http.expectOne('/api/admin/clients/c1');
    expect(del.request.method).toBe('DELETE');
    del.flush(null);
  });
});
