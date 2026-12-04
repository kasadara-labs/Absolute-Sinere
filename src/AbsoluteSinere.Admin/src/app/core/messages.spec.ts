import { HttpErrorResponse, provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { FormControl, FormGroup } from '@angular/forms';
import { FormErrors } from '../shared/ui';
import { errorLine, fallbackCode, toApiError } from './api-error';
import { handleSaveError } from './forms';
import { MessageCatalog, severityOf } from './messages.service';
import { ToastService } from './ui.services';

function problem(status: number, body: unknown): HttpErrorResponse {
  return new HttpErrorResponse({ status, statusText: 'x', error: body, url: '/api/admin/x' });
}

describe('message codes on errors', () => {
  it('takes the code from problem+json', () => {
    expect(toApiError(problem(400, { title: 'Invalid', status: 400, code: 'E5001', errors: { name: ['Required.'] } })).code).toBe('E5001');
    expect(toApiError(problem(400, { title: 'Bad', code: 'E6004' })).code).toBe('E6004');
  });

  it('falls back by status when the code is missing or malformed, E9001 otherwise', () => {
    expect(toApiError(problem(409, { title: 'Conflict' })).code).toBe('E5004');
    expect(toApiError(problem(403, null)).code).toBe('E5003');
    expect(toApiError(problem(429, null)).code).toBe('E9002');
    expect(toApiError(problem(500, { code: 'not-a-code' })).code).toBe('E9001');
    expect(toApiError(problem(0, null)).code).toBe('E9001');
    expect(toApiError(new Error('boom')).code).toBe('E9001');
    expect(fallbackCode(400)).toBe('E5001');
  });

  it('formats one-line inline errors with the code first', () => {
    expect(errorLine(problem(400, { code: 'E5001', errors: { principalId: ['Platform roles can only be assigned to IdP users.'] } })))
      .toBe('E5001 - Platform roles can only be assigned to IdP users.');
    expect(errorLine(problem(409, { title: 'Conflict', detail: 'Name already exists.', code: 'E5004' }))).toBe('E5004 - Name already exists.');
  });

  it('returns a coded form problem from a failed save', () => {
    const form = new FormGroup({ name: new FormControl('') });
    const host = document.createElement('div');
    const p = handleSaveError(form, toApiError(problem(400, { code: 'E5001', errors: { name: ['Taken.'], other: ['Global.'] } })), host);
    expect(p).toEqual({ code: 'E5001', messages: ['Global.'] });
    expect(form.controls.name.errors).toEqual({ server: 'Taken.' });
  });

  it('derives severity from the code letter', () => {
    expect([severityOf('E5001'), severityOf('W5003'), severityOf('S5002'), severityOf('I1000')]).toEqual(['Error', 'Warning', 'Success', 'Info']);
  });
});

describe('MessageCatalog, toasts and form alerts', () => {
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({ providers: [provideHttpClient(), provideHttpClientTesting()] });
    http = TestBed.inject(HttpTestingController);
  });

  it('loads the dictionary once and prefers server titles over built-in fallbacks', () => {
    const catalog = TestBed.inject(MessageCatalog);
    expect(catalog.title('E5001')).toBe('Check the highlighted fields');
    catalog.ensureLoaded();
    http.expectOne('/api/admin/messages').flush([
      { code: 'E5001', severity: 'Error', area: 'Administration', title: 'Fix the highlighted fields', message: 'm', resolution: 'Correct and resubmit.', httpStatus: 400 },
    ]);
    catalog.ensureLoaded();
    http.expectNone('/api/admin/messages');
    expect(catalog.headline('E5001')).toBe('E5001 - Fix the highlighted fields');
    expect(catalog.resolution('E5001')).toBe('Correct and resubmit.');
    expect(catalog.title('E7777')).toBe('Unexpected error');
    http.verify();
  });

  it('error toasts carry the problem code; success toasts the chosen code', () => {
    const toast = TestBed.inject(ToastService);
    toast.error(problem(404, { title: 'Not found', detail: 'Client no longer exists.', code: 'E5002' }));
    toast.error(new Error('boom'));
    toast.success('S5002', 'Client created.');
    expect(toast.toasts().map(t => [t.code, t.tone])).toEqual([['E5002', 'error'], ['E9001', 'error'], ['S5002', 'success']]);
    expect(toast.toasts()[0].message).toBe('Client no longer exists.');
  });

  it('form error alert shows the code prominently with its title', async () => {
    const fixture = TestBed.createComponent(FormErrors);
    fixture.componentRef.setInput('problem', { code: 'E5004', messages: ['Client ID already exists.'] });
    await fixture.whenStable();
    http.match('/api/admin/messages').forEach(r => r.flush([]));
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[role="alert"] .msg-code')?.textContent).toBe('E5004');
    expect(el.textContent).toContain('Conflict with existing data');
    expect(el.textContent).toContain('Client ID already exists.');

    fixture.componentRef.setInput('problem', null);
    await fixture.whenStable();
    expect(el.querySelector('[role="alert"]')).toBeNull();
  });
});
