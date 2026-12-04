import { AbstractControl, ValidationErrors, ValidatorFn } from '@angular/forms';

/** Splits a one-per-line textarea value into trimmed, de-duplicated, non-empty lines. */
export function splitLines(value: string | null | undefined): string[] {
  return [...new Set((value ?? '').split(/\r?\n/).map(l => l.trim()).filter(l => l.length > 0))];
}

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
const FORBIDDEN_SCHEMES = new Set(['javascript:', 'data:', 'vbscript:', 'file:', 'blob:', 'about:']);

/**
 * OAuth redirect URI rules: absolute https URL; http only for loopback (localhost/127.0.0.1/[::1], any port);
 * or a private-use (custom) scheme such as com.example.app:/callback (RFC 8252). No fragments, no credentials.
 * Returns an error message, or null when valid.
 */
export function redirectUriError(raw: string): string | null {
  let url: URL;
  try { url = new URL(raw); } catch { return 'is not an absolute URI'; }
  if (url.hash || raw.includes('#')) return 'must not contain a fragment (#)';
  if (url.username || url.password) return 'must not contain credentials';
  if (FORBIDDEN_SCHEMES.has(url.protocol)) return `uses a forbidden scheme (${url.protocol})`;
  if (url.protocol === 'https:') return url.hostname ? null : 'is missing a host';
  if (url.protocol === 'http:') return LOOPBACK_HOSTS.has(url.hostname) ? null : 'must use https (http is only allowed for localhost)';
  // Private-use URI scheme: RFC 8252 recommends reverse-domain notation (contains a dot).
  return /^[a-z][a-z0-9+.-]*\.[a-z0-9+.-]+:$/i.test(url.protocol) ? null : 'custom schemes must use reverse-domain notation (e.g. com.example.app:/callback)';
}

/** Validates a newline-separated list of redirect URIs. */
export function redirectUriListValidator(): ValidatorFn {
  return (control: AbstractControl<string | null>): ValidationErrors | null => {
    const problems = splitLines(control.value)
      .map(line => ({ line, error: redirectUriError(line) }))
      .filter((p): p is { line: string; error: string } => p.error !== null);
    return problems.length ? { redirectUris: problems.map(p => `"${p.line}" ${p.error}`).join('; ') } : null;
  };
}

/** Absolute https URL (http allowed for loopback in development). */
export function httpsUrlValidator(allowLoopbackHttp = true): ValidatorFn {
  return (control: AbstractControl<string | null>): ValidationErrors | null => {
    const v = (control.value ?? '').trim();
    if (!v) return null;
    try {
      const url = new URL(v);
      if (url.protocol === 'https:' && url.hostname) return null;
      if (allowLoopbackHttp && url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname)) return null;
      return { url: 'Must be an absolute https:// URL.' };
    } catch {
      return { url: 'Must be an absolute https:// URL.' };
    }
  };
}

/** Absolute URI (e.g. SAML entityID: URL or URN). */
export function absoluteUriValidator(): ValidatorFn {
  return (control: AbstractControl<string | null>): ValidationErrors | null => {
    const v = (control.value ?? '').trim();
    if (!v) return null;
    return /^[a-z][a-z0-9+.-]*:\S+$/i.test(v) ? null : { uri: 'Must be an absolute URI (for example https://sp.example.com/saml or urn:example:sp).' };
  };
}

function isJsonObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

const PRIVATE_JWK_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k'];

/** Public JWK (JSON object with kty, no private key material). Empty is valid (optional). */
export function publicJwkValidator(): ValidatorFn {
  return (control: AbstractControl<string | null>): ValidationErrors | null => {
    const v = (control.value ?? '').trim();
    if (!v) return null;
    let parsed: unknown;
    try { parsed = JSON.parse(v); } catch { return { jwk: 'Not valid JSON.' }; }
    if (!isJsonObject(parsed)) return { jwk: 'Must be a single JWK JSON object.' };
    const jwk = parsed;
    if (typeof jwk['kty'] !== 'string') return { jwk: 'Missing "kty" member.' };
    if (jwk['kty'] !== 'RSA') return { jwk: 'Only RSA public keys (2048 bits or more) can be used for ID token encryption.' };
    const leaked = PRIVATE_JWK_MEMBERS.filter(m => m in jwk);
    if (leaked.length) return { jwk: `Contains private key material (${leaked.join(', ')}). Paste the public key only.` };
    return null;
  };
}

/** Normalises a certificate (PEM or base64 DER) to bare base64; returns null when it doesn't look like one. */
export function normalizeCertificate(input: string): string | null {
  const body = input
    .replace(/-----BEGIN CERTIFICATE-----/g, '')
    .replace(/-----END CERTIFICATE-----/g, '')
    .replace(/\s+/g, '');
  if (body.length < 100 || !/^[A-Za-z0-9+/]+={0,2}$/.test(body) || body.length % 4 !== 0) return null;
  // DER X.509 certificates start with a SEQUENCE tag (0x30) -> base64 "MI".
  return body.startsWith('MI') ? body : null;
}

export function certificateValidator(): ValidatorFn {
  return (control: AbstractControl<string | null>): ValidationErrors | null => {
    const v = (control.value ?? '').trim();
    if (!v) return null;
    return normalizeCertificate(v) ? null : { certificate: 'Paste a PEM certificate (-----BEGIN CERTIFICATE-----) or base64-encoded DER.' };
  };
}

/** First human-readable error message for a control (used by <app-field>). */
export function controlErrorMessage(errors: ValidationErrors | null, label: string): string | null {
  if (!errors) return null;
  if (typeof errors['server'] === 'string') return errors['server'];
  if (errors['required']) return `${label} is required.`;
  const min = errors['min'] as { min: number } | undefined;
  if (min) return `${label} must be at least ${min.min}.`;
  const max = errors['max'] as { max: number } | undefined;
  if (max) return `${label} must be at most ${max.max}.`;
  const minLength = errors['minlength'] as { requiredLength: number } | undefined;
  if (minLength) return `${label} must be at least ${minLength.requiredLength} characters.`;
  const maxLength = errors['maxlength'] as { requiredLength: number } | undefined;
  if (maxLength) return `${label} must be at most ${maxLength.requiredLength} characters.`;
  if (errors['pattern']) return `${label} has an invalid format.`;
  if (errors['email']) return `${label} must be a valid email address.`;
  for (const value of Object.values(errors)) {
    if (typeof value === 'string') return value;
  }
  return `${label} is invalid.`;
}

/**
 * Public RSA key for token encryption (JWE): JWK JSON, PEM "PUBLIC KEY" / "RSA PUBLIC KEY", or PEM / base64 X.509
 * certificate. Private keys are rejected client-side so they never leave the browser. Size (>= 2048) is checked server-side.
 */
export function encryptionKeyError(raw: string): string | null {
  const v = raw.trim();
  if (!v) return null;
  if (/PRIVATE KEY-----/.test(v)) return 'This is a private key. Paste the public key or certificate only - never share the private key.';
  if (v.startsWith('{')) {
    let parsed: unknown;
    try { parsed = JSON.parse(v); } catch { return 'Not valid JSON.'; }
    if (!isJsonObject(parsed)) return 'Must be a single JWK JSON object.';
    const jwk: Record<string, unknown> = parsed;
    if (jwk['kty'] !== 'RSA') return 'Only RSA keys are supported (kty must be "RSA").';
    const leaked = PRIVATE_JWK_MEMBERS.filter(m => m in jwk);
    if (leaked.length) return `Contains private key material (${leaked.join(', ')}). Paste the public key only.`;
    if (typeof jwk['n'] !== 'string' || typeof jwk['e'] !== 'string') return 'An RSA JWK needs "n" and "e" members.';
    return null;
  }
  if (/-----BEGIN (RSA )?PUBLIC KEY-----[\s\S]+-----END (RSA )?PUBLIC KEY-----/.test(v)) return null;
  if (normalizeCertificate(v)) return null;
  return 'Paste a JWK (JSON), a PEM public key (-----BEGIN PUBLIC KEY-----) or a PEM/base64 X.509 certificate.';
}

/** Validates the key text and requires it when `enabled()` is true and no key is stored yet. */
export function encryptionKeyValidator(enabled: () => boolean, hasStoredKey: () => boolean): ValidatorFn {
  return (control: AbstractControl<string | null>): ValidationErrors | null => {
    const v = (control.value ?? '').trim();
    if (!v) return enabled() && !hasStoredKey() ? { encryptionKey: 'A public key is required to enable encryption.' } : null;
    const err = encryptionKeyError(v);
    return err ? { encryptionKey: err } : null;
  };
}
