import { FormControl } from '@angular/forms';
import { normalizeCertificate, publicJwkValidator, redirectUriError, redirectUriListValidator, splitLines } from './validators';

describe('redirect URI validation', () => {
  it.each([
    'https://app.example.com/signin-oidc',
    'http://localhost:5173/callback',
    'http://127.0.0.1:8080/cb',
    'http://[::1]/cb',
    'com.example.app:/oauth2redirect',
  ])('accepts %s', uri => expect(redirectUriError(uri)).toBeNull());

  it.each([
    ['http://app.example.com/cb', 'https'],
    ['https://app.example.com/cb#frag', 'fragment'],
    ['javascript:alert(1)', 'forbidden'],
    ['/relative/path', 'absolute'],
    ['myapp:/cb', 'reverse-domain'],
    ['https://user:pw@app.example.com/cb', 'credentials'],
  ])('rejects %s', (uri, why) => expect(redirectUriError(uri)).toContain(why));

  it('validates every line of a textarea', () => {
    const c = new FormControl('https://ok.example.com/cb\nhttp://bad.example.com/cb', { validators: redirectUriListValidator(), nonNullable: true });
    expect(String(c.errors?.['redirectUris'])).toContain('bad.example.com');
    expect(splitLines(' a \n\n b\na ')).toEqual(['a', 'b']);
  });
});

describe('publicJwkValidator', () => {
  const v = publicJwkValidator();
  it('accepts an RSA public key and empty input', () => {
    expect(v(new FormControl('{"kty":"RSA","n":"abc","e":"AQAB"}'))).toBeNull();
    expect(v(new FormControl(''))).toBeNull();
  });
  it('rejects invalid JSON, arrays and private keys', () => {
    expect(v(new FormControl('{oops'))).toEqual({ jwk: 'Not valid JSON.' });
    expect(v(new FormControl('[]'))).not.toBeNull();
    expect(String(v(new FormControl('{"kty":"RSA","n":"a","e":"AQAB","d":"secret"}'))?.['jwk'])).toContain('private');
  });
});

describe('normalizeCertificate', () => {
  const body = 'MII' + 'A'.repeat(129);
  it('strips PEM armour and whitespace', () => {
    expect(normalizeCertificate(`-----BEGIN CERTIFICATE-----\n${body.slice(0, 64)}\n${body.slice(64)}\n-----END CERTIFICATE-----`)).toBe(body);
  });
  it('rejects non-certificates', () => {
    expect(normalizeCertificate('hello world')).toBeNull();
  });
});
