import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';
import {
  ApiKeyCreated, ApiKeyInfo, BulkPermissionsResult, MessageInfo, UserType, ApplicationInfo, ApplicationUpsert, AuditEvent, ClientCreated, ClientDetail, ClientIntegration,
  ClientUpsert, Dashboard, DeviceAuthorizationInfo, FederationMapping, FederationProviderInfo, FederationProviderUpsert,
  FederationTestResult, KeyInfo, KeyUse, Me, Paged, PermissionInfo, PrincipalResult, PrincipalType, QrLoginInfo, RoleAssignment,
  RoleInfo, SamlIdpInfo, SamlSpDetail, SamlSpUpsert, ScopeInfo, ScopeKind, SecretCreated, SecretInfo, ServicePrincipalInfo,
  SessionInfo, Settings, Status, UserDetail, UserSummary, UserCreate, UserCreated, UserProfileUpdate, LinkIssued, LinkDelivery, UserAccess,
  PermissionOverrideChange, ImportResult,
} from './models';

export const API_BASE = '/api/admin';
export const DEFAULT_PAGE_SIZE = 25;
/** Page size used to populate pickers/selects (contract does not define an "all" endpoint). */
export const LOOKUP_PAGE_SIZE = 100;

export type QueryValue = string | number | boolean | null | undefined;
export type Query = Readonly<Record<string, QueryValue>>;

/** Builds HttpParams, omitting empty values so the server sees only meaningful filters. */
export function toParams(query: Query = {}): HttpParams {
  let params = new HttpParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === null || value === undefined || value === '') continue;
    params = params.set(key, String(value));
  }
  return params;
}

/** Same-origin URL with query string for plain links (e.g. CSV export). */
export function apiUrl(path: string, query: Query = {}): string {
  const qs = toParams(query).toString();
  return `${API_BASE}${path}${qs ? `?${qs}` : ''}`;
}

const enc = encodeURIComponent;

@Injectable({ providedIn: 'root' })
export class ApiService {
  private readonly http = inject(HttpClient);

  private get<T>(path: string, query?: Query): Observable<T> {
    return this.http.get<T>(`${API_BASE}${path}`, { params: toParams(query) });
  }
  private post<T>(path: string, body: unknown = {}): Observable<T> {
    return this.http.post<T>(`${API_BASE}${path}`, body);
  }
  private put<T>(path: string, body: unknown): Observable<T> {
    return this.http.put<T>(`${API_BASE}${path}`, body);
  }
  private delete(path: string): Observable<void> {
    return this.http.delete<void>(`${API_BASE}${path}`);
  }

  me(): Observable<Me> { return this.get('/me'); }
  messages(): Observable<MessageInfo[]> { return this.get('/messages'); }
  dashboard(): Observable<Dashboard> { return this.get('/dashboard'); }
  settings(): Observable<Settings> { return this.get('/settings'); }

  readonly applications = {
    list: (q: Query) => this.get<Paged<ApplicationInfo>>('/applications', q),
    get: (id: string) => this.get<ApplicationInfo>(`/applications/${enc(id)}`),
    create: (body: ApplicationUpsert) => this.post<ApplicationInfo>('/applications', body),
    update: (id: string, body: ApplicationUpsert) => this.put<ApplicationInfo>(`/applications/${enc(id)}`, body),
    setEnabled: (id: string, enabled: boolean) => this.post<unknown>(`/applications/${enc(id)}/${enabled ? 'enable' : 'disable'}`),
    delete: (id: string) => this.delete(`/applications/${enc(id)}`),
  };

  readonly clients = {
    list: (q: Query) => this.get<Paged<ClientDetail>>('/clients', q),
    get: (id: string) => this.get<ClientDetail>(`/clients/${enc(id)}`),
    create: (body: ClientUpsert) => this.post<ClientCreated>('/clients', body),
    update: (id: string, body: ClientUpsert) => this.put<ClientDetail>(`/clients/${enc(id)}`, body),
    setEnabled: (id: string, enabled: boolean) => this.post<unknown>(`/clients/${enc(id)}/${enabled ? 'enable' : 'disable'}`),
    delete: (id: string) => this.delete(`/clients/${enc(id)}`),
    createSecret: (id: string, body: { description?: string; expiresInDays?: number }) =>
      this.post<SecretCreated>(`/clients/${enc(id)}/secrets`, body),
    revokeSecret: (id: string, secretId: string) => this.post<SecretInfo>(`/clients/${enc(id)}/secrets/${enc(secretId)}/revoke`),
    integration: (id: string) => this.get<ClientIntegration>(`/clients/${enc(id)}/integration`),
  };

  readonly scopes = {
    list: () => this.get<ScopeInfo[]>('/scopes'),
    create: (body: { name: string; description?: string; kind: ScopeKind; applicationId?: string }) => this.post<ScopeInfo>('/scopes', body),
    delete: (id: string) => this.delete(`/scopes/${enc(id)}`),
  };

  readonly saml = {
    list: (q: Query) => this.get<Paged<SamlSpDetail>>('/saml/service-providers', q),
    get: (id: string) => this.get<SamlSpDetail>(`/saml/service-providers/${enc(id)}`),
    create: (body: SamlSpUpsert) => this.post<SamlSpDetail>('/saml/service-providers', body),
    update: (id: string, body: SamlSpUpsert) => this.put<SamlSpDetail>(`/saml/service-providers/${enc(id)}`, body),
    setEnabled: (id: string, enabled: boolean) => this.post<unknown>(`/saml/service-providers/${enc(id)}/${enabled ? 'enable' : 'disable'}`),
    delete: (id: string) => this.delete(`/saml/service-providers/${enc(id)}`),
    parseMetadata: (body: { xml?: string; url?: string }) => this.post<SamlSpUpsert>('/saml/metadata/parse', body),
    idp: () => this.get<SamlIdpInfo>('/saml/idp'),
  };

  readonly federation = {
    list: () => this.get<FederationProviderInfo[]>('/federation/providers'),
    get: (id: string) => this.get<FederationProviderInfo>(`/federation/providers/${enc(id)}`),
    create: (body: FederationProviderUpsert) => this.post<FederationProviderInfo>('/federation/providers', body),
    update: (id: string, body: FederationProviderUpsert) => this.put<FederationProviderInfo>(`/federation/providers/${enc(id)}`, body),
    setEnabled: (id: string, enabled: boolean) => this.post<unknown>(`/federation/providers/${enc(id)}/${enabled ? 'enable' : 'disable'}`),
    delete: (id: string) => this.delete(`/federation/providers/${enc(id)}`),
    test: (id: string) => this.post<FederationTestResult>(`/federation/providers/${enc(id)}/test`),
    mappings: (id: string) => this.get<FederationMapping[]>(`/federation/providers/${enc(id)}/mappings`),
    addMapping: (id: string, body: { claimValue: string; roleId: string }) => this.post<unknown>(`/federation/providers/${enc(id)}/mappings`, body),
    deleteMapping: (id: string, mappingId: string) => this.delete(`/federation/providers/${enc(id)}/mappings/${enc(mappingId)}`),
  };

  readonly users = {
    list: (q: Query) => this.get<Paged<UserSummary>>('/users', q),
    get: (id: string) => this.get<UserDetail>(`/users/${enc(id)}`),
    setEnabled: (id: string, enabled: boolean) => this.post<unknown>(`/users/${enc(id)}/${enabled ? 'enable' : 'disable'}`),
    revokeSessions: (id: string) => this.post<{ revoked: number }>(`/users/${enc(id)}/sessions/revoke`),
    setType: (id: string, userType: UserType) => this.post<UserSummary>(`/users/${enc(id)}/type`, { userType }),
    create: (body: UserCreate) => this.post<UserCreated>('/users', body),
    update: (id: string, body: UserProfileUpdate) => this.put<unknown>(`/users/${enc(id)}`, body),
    invite: (id: string, delivery: LinkDelivery = 'email') => this.post<LinkIssued>(`/users/${enc(id)}/invite`, { delivery }),
    resetLink: (id: string, delivery: LinkDelivery = 'email') => this.post<LinkIssued>(`/users/${enc(id)}/password-reset`, { mode: 'link', delivery }),
    setTemporaryPassword: (id: string, password: string) => this.post<unknown>(`/users/${enc(id)}/password-reset`, { mode: 'temporary', password }),
    lock: (id: string, reason?: string) => this.post<unknown>(`/users/${enc(id)}/lock`, { reason }),
    unlock: (id: string) => this.post<unknown>(`/users/${enc(id)}/unlock`),
    access: (id: string, applicationId: string) => this.get<UserAccess>(`/users/${enc(id)}/access`, { applicationId }),
    setOverrides: (id: string, applicationId: string, overrides: PermissionOverrideChange[]) =>
      this.put<UserAccess>(`/users/${enc(id)}/permission-overrides`, { applicationId, overrides }),
    import: (body: { csv: string; dryRun: boolean; sendInvites: boolean }) => this.post<ImportResult>('/users/import', body),
    importTemplateUrl: () => apiUrl('/users/import/template'),
  };

  readonly roles = {
    list: (applicationId: string) => this.get<RoleInfo[]>('/roles', { applicationId }),
    get: (id: string) => this.get<RoleInfo>(`/roles/${enc(id)}`),
    create: (body: { applicationId: string; name: string; description?: string }) => this.post<RoleInfo>('/roles', body),
    update: (id: string, body: { name: string; description?: string; status: Status }) => this.put<RoleInfo>(`/roles/${enc(id)}`, body),
    delete: (id: string) => this.delete(`/roles/${enc(id)}`),
    setPermissions: (id: string, permissionIds: string[]) => this.put<RoleInfo>(`/roles/${enc(id)}/permissions`, { permissionIds }),
  };

  readonly permissions = {
    list: (applicationId: string) => this.get<PermissionInfo[]>('/permissions', { applicationId }),
    create: (body: { applicationId: string; name: string; description?: string }) => this.post<PermissionInfo>('/permissions', body),
    bulk: (body: { applicationId: string; names: string[]; description?: string }) => this.post<BulkPermissionsResult>('/permissions/bulk', body),
    delete: (id: string) => this.delete(`/permissions/${enc(id)}`),
  };

  readonly roleAssignments = {
    list: (q: { roleId?: string; principalId?: string }) => this.get<RoleAssignment[]>('/role-assignments', q),
    create: (body: { roleId: string; principalType: PrincipalType; principalId: string }) => this.post<RoleAssignment>('/role-assignments', body),
    delete: (id: string) => this.delete(`/role-assignments/${enc(id)}`),
  };

  searchPrincipals(q: string): Observable<PrincipalResult[]> { return this.get('/principals/search', { q }); }

  readonly servicePrincipals = {
    list: () => this.get<ServicePrincipalInfo[]>('/service-principals'),
    create: (body: { name: string; owner?: string }) => this.post<ServicePrincipalInfo>('/service-principals', body),
  };

  readonly apiKeys = {
    list: (q: Query) => this.get<Paged<ApiKeyInfo>>('/api-keys', q),
    create: (body: { name: string; applicationId: string; servicePrincipalId: string; scopes: string[]; expiresInDays?: number }) =>
      this.post<ApiKeyCreated>('/api-keys', body),
    rotate: (id: string, body: { expiresInDays?: number; revokeOldAfterMinutes?: number }) => this.post<ApiKeyCreated>(`/api-keys/${enc(id)}/rotate`, body),
    revoke: (id: string) => this.post<ApiKeyInfo>(`/api-keys/${enc(id)}/revoke`),
  };

  readonly keys = {
    list: () => this.get<KeyInfo[]>('/keys'),
    create: (use: KeyUse) => this.post<KeyInfo>('/keys', { use }),
    activate: (id: string) => this.post<unknown>(`/keys/${enc(id)}/activate`),
    retire: (id: string) => this.post<unknown>(`/keys/${enc(id)}/retire`),
  };

  readonly sessions = {
    list: (q: Query) => this.get<Paged<SessionInfo>>('/sessions', q),
    revoke: (id: string) => this.post<unknown>(`/sessions/${enc(id)}/revoke`),
  };

  readonly audit = {
    list: (q: Query) => this.get<Paged<AuditEvent>>('/audit', q),
    eventTypes: () => this.get<string[]>('/audit/event-types'),
    exportUrl: (q: Query) => apiUrl('/audit/export', q),
  };

  deviceAuthorizations(q: Query): Observable<Paged<DeviceAuthorizationInfo>> { return this.get('/device-authorizations', q); }
  qrLogins(q: Query): Observable<Paged<QrLoginInfo>> { return this.get('/qr-logins', q); }
}

/** SAML IdP metadata as an XML file download (`/saml/metadata?download=1`, contract v1.1 section 5). */
export function samlMetadataDownloadUrl(idp: { downloadUrl?: string; metadataUrl: string }): string {
  return idp.downloadUrl ?? `${idp.metadataUrl}${idp.metadataUrl.includes('?') ? '&' : '?'}download=1`;
}
