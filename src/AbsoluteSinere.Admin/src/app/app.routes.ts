import { Routes } from '@angular/router';
import { unsavedChangesGuard } from './core/unsaved.guard';

export const routes: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'dashboard' },
  { path: 'dashboard', title: 'Dashboard', loadComponent: () => import('./features/dashboard/dashboard').then(m => m.DashboardPage) },

  { path: 'applications', title: 'Applications', loadComponent: () => import('./features/applications/application-list').then(m => m.ApplicationListPage) },
  { path: 'applications/new', title: 'New application', canDeactivate: [unsavedChangesGuard],
    loadComponent: () => import('./features/applications/application-edit').then(m => m.ApplicationEditPage) },
  { path: 'applications/:id', title: 'Application', loadComponent: () => import('./features/applications/application-detail').then(m => m.ApplicationDetailPage) },
  { path: 'applications/:id/edit', title: 'Edit application', canDeactivate: [unsavedChangesGuard],
    loadComponent: () => import('./features/applications/application-edit').then(m => m.ApplicationEditPage) },

  { path: 'clients', title: 'OIDC / OAuth clients', loadComponent: () => import('./features/clients/client-list').then(m => m.ClientListPage) },
  { path: 'clients/new', title: 'New client', canDeactivate: [unsavedChangesGuard],
    loadComponent: () => import('./features/clients/client-edit').then(m => m.ClientEditPage) },
  { path: 'clients/:id', title: 'Client', canDeactivate: [unsavedChangesGuard],
    loadComponent: () => import('./features/clients/client-edit').then(m => m.ClientEditPage) },

  { path: 'saml', title: 'SAML service providers', loadComponent: () => import('./features/saml/saml-list').then(m => m.SamlListPage) },
  { path: 'saml/new', title: 'New SAML service provider', canDeactivate: [unsavedChangesGuard],
    loadComponent: () => import('./features/saml/saml-edit').then(m => m.SamlEditPage) },
  { path: 'saml/:id', title: 'SAML service provider', canDeactivate: [unsavedChangesGuard],
    loadComponent: () => import('./features/saml/saml-edit').then(m => m.SamlEditPage) },

  { path: 'federation', title: 'External identity providers', loadComponent: () => import('./features/federation/federation-list').then(m => m.FederationListPage) },
  { path: 'federation/new', title: 'New external identity provider', canDeactivate: [unsavedChangesGuard],
    loadComponent: () => import('./features/federation/federation-edit').then(m => m.FederationEditPage) },
  { path: 'federation/:id', title: 'External identity provider', canDeactivate: [unsavedChangesGuard],
    loadComponent: () => import('./features/federation/federation-edit').then(m => m.FederationEditPage) },

  { path: 'users', pathMatch: 'full', redirectTo: 'users/app' },
  { path: 'users/idp', title: 'IdP users', data: { userType: 'IdpUser' }, loadComponent: () => import('./features/users/user-list').then(m => m.UserListPage) },
  { path: 'users/app', title: 'App users', data: { userType: 'AppUser' }, loadComponent: () => import('./features/users/user-list').then(m => m.UserListPage) },
  { path: 'users/new', title: 'New user', canDeactivate: [unsavedChangesGuard], loadComponent: () => import('./features/users/user-create').then(m => m.UserCreatePage) },
  { path: 'users/import', title: 'Import users', canDeactivate: [unsavedChangesGuard], loadComponent: () => import('./features/users/user-import').then(m => m.UserImportPage) },
  { path: 'users/:id', title: 'User', canDeactivate: [unsavedChangesGuard], loadComponent: () => import('./features/users/user-detail').then(m => m.UserDetailPage) },

  { path: 'roles', title: 'Roles and permissions', loadComponent: () => import('./features/roles/roles').then(m => m.RolesPage) },
  { path: 'roles/:id', title: 'Role', loadComponent: () => import('./features/roles/role-detail').then(m => m.RoleDetailPage) },

  { path: 'api-keys', title: 'API keys', loadComponent: () => import('./features/api-keys/api-key-list').then(m => m.ApiKeyListPage) },
  { path: 'api-keys/new', title: 'New API key', canDeactivate: [unsavedChangesGuard],
    loadComponent: () => import('./features/api-keys/api-key-create').then(m => m.ApiKeyCreatePage) },

  { path: 'keys', title: 'Keys and certificates', loadComponent: () => import('./features/keys/keys').then(m => m.KeysPage) },
  { path: 'sessions', title: 'Sessions', loadComponent: () => import('./features/sessions/sessions').then(m => m.SessionsPage) },
  { path: 'audit', title: 'Audit log', loadComponent: () => import('./features/audit/audit').then(m => m.AuditPage) },
  { path: 'device', title: 'Device authorization', loadComponent: () => import('./features/device/device').then(m => m.DevicePage) },
  { path: 'qr', title: 'QR login', loadComponent: () => import('./features/qr/qr').then(m => m.QrPage) },
  { path: 'local-sign-in', title: 'Local sign-in', loadComponent: () => import('./features/settings/local-sign-in').then(m => m.LocalSignInPage) },
  { path: 'messages', title: 'Message codes', loadComponent: () => import('./features/messages/messages').then(m => m.MessagesPage) },
  { path: 'settings', title: 'Settings', loadComponent: () => import('./features/settings/settings').then(m => m.SettingsPage) },
  { path: 'branding', title: 'Branding', canDeactivate: [unsavedChangesGuard], loadComponent: () => import('./features/branding/branding').then(m => m.BrandingPage) },

  { path: '**', title: 'Not found', loadComponent: () => import('./features/not-found').then(m => m.NotFoundPage) },
];
