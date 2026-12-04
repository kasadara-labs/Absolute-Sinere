import { FederationKind } from '../../core/models';

export interface KindInfo { value: FederationKind; label: string; authorityHint: string; placeholder: string; groupsClaim: string; help: string; }

export const KINDS: readonly KindInfo[] = [
  {
    value: 'entra', label: 'Microsoft Entra ID', placeholder: 'https://login.microsoftonline.com/{tenant-id}/v2.0',
    authorityHint: 'https://login.microsoftonline.com/{tenant}/v2.0 - use the tenant ID (GUID) rather than "common" so only your tenant can sign in.',
    groupsClaim: 'groups',
    help: 'In Entra: App registrations -> New registration -> Web redirect URI = the callback URL below. Create a client secret under Certificates & secrets. For group mappings, add the "groups" claim under Token configuration.',
  },
  {
    value: 'okta', label: 'Okta', placeholder: 'https://{org}.okta.com/oauth2/default',
    authorityHint: 'https://{org}.okta.com/oauth2/default (custom authorization server) or https://{org}.okta.com (org server).',
    groupsClaim: 'groups',
    help: 'In Okta: Applications -> Create App Integration -> OIDC -> Web Application. Sign-in redirect URI = the callback URL below. Add a "groups" claim to the authorization server for group mappings.',
  },
  {
    value: 'oidc', label: 'Generic OpenID Connect', placeholder: 'https://idp.example.com',
    authorityHint: 'The issuer URL; /.well-known/openid-configuration must be served below it.',
    groupsClaim: 'groups',
    help: 'Register a confidential web client at the provider with the callback URL below as its redirect URI (authorization code flow).',
  },
];

export const KIND_LABELS: Readonly<Record<string, KindInfo>> = Object.fromEntries(KINDS.map(k => [k.value, k]));
