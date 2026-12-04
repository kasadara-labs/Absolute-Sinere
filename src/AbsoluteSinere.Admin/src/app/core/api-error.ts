import { HttpErrorResponse } from '@angular/common/http';
import { AbstractControl, FormArray, FormGroup } from '@angular/forms';

export type ApiErrorKind = 'network' | 'unauthorized' | 'forbidden' | 'notFound' | 'validation' | 'conflict' | 'server' | 'unknown';

/** Normalised RFC 7807 problem (or transport failure). Never carries raw stack traces to the UI. */
export class ApiError extends Error {
  constructor(
    readonly kind: ApiErrorKind,
    readonly status: number,
    readonly title: string,
    readonly detail: string | undefined,
    readonly fieldErrors: Readonly<Record<string, readonly string[]>>,
    /** Message dictionary code (problem+json `code`, e.g. "E5001"); derived from the status when absent. */
    readonly code: string = fallbackCode(status),
  ) {
    super(detail ?? title);
    this.name = 'ApiError';
  }

  /** Human-readable, non-technical message for alerts. */
  get userMessage(): string {
    switch (this.kind) {
      case 'network': return 'The server could not be reached. Check your connection and try again.';
      case 'unauthorized': return 'Your session has expired. Redirecting to sign in...';
      case 'forbidden': return 'You do not have permission to perform this action.';
      case 'notFound': return this.detail ?? 'The requested item no longer exists.';
      case 'validation': return this.detail ?? 'Some fields need attention.';
      case 'conflict': return this.detail ?? this.title;
      case 'server': return 'Something went wrong on the server. Try again; if it persists, check the audit log or server logs.';
      default: return this.detail ?? this.title;
    }
  }
}

export const MESSAGE_CODE = /^[EWSI]\d{4}$/;

/** Code used when a response carries no dictionary code (older server, proxy error, network failure). */
export function fallbackCode(status: number): string {
  switch (status) {
    case 400: case 422: return 'E5001';
    case 404: return 'E5002';
    case 403: return 'E5003';
    case 409: return 'E5004';
    case 429: return 'E9002';
    default: return 'E9001';
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readFieldErrors(value: unknown): Record<string, string[]> {
  const result: Record<string, string[]> = {};
  if (!isRecord(value)) return result;
  for (const [key, messages] of Object.entries(value)) {
    if (Array.isArray(messages)) {
      const texts = messages.filter((m): m is string => typeof m === 'string');
      if (texts.length) result[key] = texts;
    } else if (typeof messages === 'string') {
      result[key] = [messages];
    }
  }
  return result;
}

function kindForStatus(status: number): ApiErrorKind {
  if (status === 0) return 'network';
  if (status === 401) return 'unauthorized';
  if (status === 403) return 'forbidden';
  if (status === 404) return 'notFound';
  if (status === 409) return 'conflict';
  if (status === 400 || status === 422) return 'validation';
  if (status >= 500) return 'server';
  return 'unknown';
}

/** Maps any thrown value (usually HttpErrorResponse) to an ApiError. */
export function toApiError(error: unknown): ApiError {
  if (error instanceof ApiError) return error;
  if (error instanceof HttpErrorResponse) {
    let body: unknown = error.error;
    if (typeof body === 'string') {
      try { body = JSON.parse(body); } catch { body = undefined; }
    }
    const problem = isRecord(body) ? body : {};
    const fieldErrors = readFieldErrors(problem['errors']);
    const title = typeof problem['title'] === 'string' ? problem['title'] : (error.statusText || 'Request failed');
    const detail = typeof problem['detail'] === 'string' ? problem['detail'] : undefined;
    const status = typeof problem['status'] === 'number' ? problem['status'] : error.status;
    const rawCode = problem['code'];
    const code = typeof rawCode === 'string' && MESSAGE_CODE.test(rawCode) ? rawCode : fallbackCode(status);
    return new ApiError(kindForStatus(status), status, title, detail, fieldErrors, code);
  }
  const message = error instanceof Error ? error.message : 'Unexpected error';
  return new ApiError('unknown', -1, 'Unexpected error', message, {}, 'E9001');
}

/**
 * Normalises a server field key ("RedirectUris[0]", "$.displayName", "Acs.Endpoints[1].Url") into a control path
 * (["redirectUris", "0"], ["displayName"], ["acs", "endpoints", "1", "url"]).
 */
export function fieldKeyToPath(key: string): string[] {
  return key
    .replace(/^\$\.?/, '')
    .replace(/\[(\d+)\]/g, '.$1')
    .split('.')
    .filter(s => s.length > 0)
    .map(s => (/^\d+$/.test(s) ? s : s.charAt(0).toLowerCase() + s.slice(1)));
}

function childControl(parent: AbstractControl, segment: string): AbstractControl | null {
  if (parent instanceof FormArray) {
    const index = Number(segment);
    return Number.isInteger(index) ? parent.at(index) ?? null : null;
  }
  if (parent instanceof FormGroup) {
    const direct = parent.get(segment);
    if (direct) return direct;
    const match = Object.keys(parent.controls).find(k => k.toLowerCase() === segment.toLowerCase());
    return match ? parent.get(match) : null;
  }
  return null;
}

/**
 * Applies server validation errors to matching form controls (as `{ server: message }`) and returns the messages that
 * could not be attached to a control so the caller can show them in a form-level alert.
 * @param aliases optional server-key -> control-path overrides (e.g. { newApplicationName: 'application.newName' }).
 */
export function applyServerErrors(form: FormGroup, error: ApiError, aliases: Record<string, string> = {}): string[] {
  const unmatched: string[] = [];
  for (const [key, messages] of Object.entries(error.fieldErrors)) {
    const aliasKey = Object.keys(aliases).find(a => a.toLowerCase() === key.replace(/^\$\.?/, '').toLowerCase());
    const path = aliasKey ? aliases[aliasKey].split('.') : fieldKeyToPath(key);
    // Walk as deep as possible; a key such as "redirectUris[2]" falls back to the nearest existing control
    // (e.g. the textarea that edits the whole list).
    let control: AbstractControl = form;
    for (const segment of path) {
      const next = childControl(control, segment);
      if (!next) break;
      control = next;
    }
    const text = messages.join(' ');
    if (control !== form) {
      control.setErrors({ ...(control.errors ?? {}), server: text });
      control.markAsTouched();
    } else {
      unmatched.push(text);
    }
  }
  return unmatched;
}

/** One-line inline error with its code: "E5001 - Platform roles can only be assigned to IdP users." */
export function errorLine(error: unknown): string {
  const err = toApiError(error);
  const fields = Object.values(err.fieldErrors).flat().join(' ');
  return `${err.code} - ${fields || err.userMessage}`;
}
