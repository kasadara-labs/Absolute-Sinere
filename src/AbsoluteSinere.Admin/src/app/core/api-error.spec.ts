import { HttpErrorResponse } from '@angular/common/http';
import { FormArray, FormControl, FormGroup } from '@angular/forms';
import { ApiError, applyServerErrors, fieldKeyToPath, toApiError } from './api-error';

function problem(status: number, body: unknown): HttpErrorResponse {
  return new HttpErrorResponse({ status, statusText: 'x', error: body, url: '/api/admin/x' });
}

describe('toApiError', () => {
  it('maps RFC 7807 validation problems with field errors', () => {
    const err = toApiError(problem(400, {
      title: 'One or more validation errors occurred.', status: 400,
      errors: { DisplayName: ['Required.'], 'RedirectUris[1]': ['Must be https.', 'No fragments.'] },
    }));
    expect(err.kind).toBe('validation');
    expect(err.status).toBe(400);
    expect(err.title).toBe('One or more validation errors occurred.');
    expect(err.fieldErrors).toEqual({ DisplayName: ['Required.'], 'RedirectUris[1]': ['Must be https.', 'No fragments.'] });
  });

  it('parses problem JSON delivered as a string body', () => {
    const err = toApiError(problem(409, JSON.stringify({ title: 'Conflict', detail: 'Client ID already exists.' })));
    expect(err.kind).toBe('conflict');
    expect(err.userMessage).toBe('Client ID already exists.');
  });

  it.each([
    [0, 'network'], [401, 'unauthorized'], [403, 'forbidden'], [404, 'notFound'], [422, 'validation'], [500, 'server'], [503, 'server'], [418, 'unknown'],
  ] as const)('maps status %i to %s', (status, kind) => {
    expect(toApiError(problem(status, null)).kind).toBe(kind);
  });

  it('never exposes server internals for 5xx', () => {
    const err = toApiError(problem(500, { title: 'Boom', detail: 'System.NullReferenceException at Foo.Bar()' }));
    expect(err.userMessage).not.toContain('NullReference');
  });

  it('ignores malformed error collections', () => {
    const err = toApiError(problem(400, { title: 'Bad', errors: { a: [1, 'ok'], b: 'single', c: null } }));
    expect(err.fieldErrors).toEqual({ a: ['ok'], b: ['single'] });
  });

  it('wraps non-HTTP errors', () => {
    const err = toApiError(new Error('boom'));
    expect(err).toBeInstanceOf(ApiError);
    expect(err.kind).toBe('unknown');
  });
});

describe('fieldKeyToPath', () => {
  it.each([
    ['DisplayName', ['displayName']],
    ['$.displayName', ['displayName']],
    ['RedirectUris[2]', ['redirectUris', '2']],
    ['AcsEndpoints[1].Url', ['acsEndpoints', '1', 'url']],
  ])('%s -> %j', (key, path) => expect(fieldKeyToPath(key)).toEqual(path));
});

describe('applyServerErrors', () => {
  function form() {
    return new FormGroup({
      displayName: new FormControl(''),
      redirectUris: new FormControl(''),
      grants: new FormGroup({ authCode: new FormControl(true) }),
      acsEndpoints: new FormArray([new FormGroup({ url: new FormControl('') }), new FormGroup({ url: new FormControl('') })]),
    });
  }

  it('attaches messages to matching controls (case-insensitive, indexed, nested) and returns the rest', () => {
    const f = form();
    const err = new ApiError('validation', 400, 'Invalid', undefined, {
      DisplayName: ['Display name is required.'],
      'RedirectUris[0]': ['Must use https.'],
      'AcsEndpoints[1].Url': ['Invalid URL.'],
      AllowedGrantTypes: ['Public clients cannot use client_credentials.'],
      Unrelated: ['Something global.'],
    });
    const unmatched = applyServerErrors(f, err, { allowedGrantTypes: 'grants' });

    expect(f.controls.displayName.errors).toEqual({ server: 'Display name is required.' });
    expect(f.controls.displayName.touched).toBe(true);
    // Indexed key falls back to the control that edits the whole list (one-per-line textarea).
    expect(f.controls.redirectUris.errors).toEqual({ server: 'Must use https.' });
    expect(f.controls.acsEndpoints.at(1).controls.url.errors).toEqual({ server: 'Invalid URL.' });
    expect(f.controls.grants.errors).toEqual({ server: 'Public clients cannot use client_credentials.' });
    expect(unmatched).toEqual(['Something global.']);
    expect(f.invalid).toBe(true);
  });

  it('clears the server error once the user edits the field', () => {
    const f = form();
    applyServerErrors(f, new ApiError('validation', 400, 'Invalid', undefined, { displayName: ['Taken.'] }));
    expect(f.controls.displayName.invalid).toBe(true);
    f.controls.displayName.setValue('Something else');
    expect(f.controls.displayName.errors).toBeNull();
  });
});
