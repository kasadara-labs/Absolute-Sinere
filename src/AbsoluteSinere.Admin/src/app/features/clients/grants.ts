import { GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS, GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN, GrantType } from '../../core/models';

export interface GrantInfo { value: GrantType; short: string; label: string; description: string; publicAllowed: boolean; }

export const GRANTS: readonly GrantInfo[] = [
  {
    value: GRANT_AUTHORIZATION_CODE, short: 'Auth code', label: 'Authorization code (+ PKCE)', publicAllowed: true,
    description: 'Interactive user sign-in for web apps, SPAs and mobile/native apps. Requires at least one redirect URI.',
  },
  {
    value: GRANT_REFRESH_TOKEN, short: 'Refresh', label: 'Refresh token', publicAllowed: true,
    description: 'Lets the client renew access tokens without the user signing in again. Tokens rotate on use.',
  },
  {
    value: GRANT_CLIENT_CREDENTIALS, short: 'Client creds', label: 'Client credentials', publicAllowed: false,
    description: 'Machine-to-machine access with no user. Confidential clients only - the client authenticates with its secret.',
  },
  {
    value: GRANT_DEVICE_CODE, short: 'Device code', label: 'Device authorization (device code)', publicAllowed: true,
    description: 'Input-constrained devices (TVs, CLIs) show a code the user enters at /activate on another device.',
  },
];

export const GRANT_LABELS: Readonly<Record<string, GrantInfo>> = Object.fromEntries(GRANTS.map(g => [g.value, g]));
