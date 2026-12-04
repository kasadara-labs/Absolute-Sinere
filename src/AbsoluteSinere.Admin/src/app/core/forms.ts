import { FormGroup } from '@angular/forms';
import { ApiError, applyServerErrors, fieldKeyToPath } from './api-error';

/** Marks everything touched and moves focus to the first invalid control (after the error text renders). */
export function revealErrors(form: FormGroup, host: HTMLElement): void {
  form.markAllAsTouched();
  setTimeout(() => {
    const el = host.querySelector<HTMLElement>('[aria-invalid="true"], input.ng-invalid, select.ng-invalid, textarea.ng-invalid');
    el?.focus();
  });
}

/** Empty strings -> undefined, so optional contract fields are omitted rather than sent blank. */
export function opt(value: string | null | undefined): string | undefined {
  const v = (value ?? '').trim();
  return v ? v : undefined;
}

/** Optional positive integer from a number input. */
export function optInt(value: number | string | null | undefined): number | undefined {
  if (value === null || value === undefined || value === '') return undefined;
  const n = Number(value);
  return Number.isFinite(n) ? Math.trunc(n) : undefined;
}

/** Form-level problem shown by <app-form-errors>: dictionary code plus messages not attached to a field. */
export interface FormProblem { code: string; messages: string[]; }

/**
 * Attaches server validation errors to controls, focuses the first invalid one and returns the form-level problem
 * (code + field errors that matched no control, or the general problem message when there were no field errors).
 */
export function handleSaveError(form: FormGroup, err: ApiError, host: HTMLElement, aliases: Record<string, string> = {}): FormProblem {
  const unmatched = applyServerErrors(form, err, aliases);
  revealErrors(form, host);
  if (unmatched.length) return { code: err.code, messages: unmatched };
  return { code: err.code, messages: Object.keys(err.fieldErrors).length ? [] : [err.userMessage] };
}

/** A step or tab of a sectioned editor and the control paths it owns. */
export interface FormSection { id: string; label: string; controls: readonly string[]; optional?: boolean; }

/**
 * Validates only the controls of one section (wizard step / tab): marks them touched and focuses the first invalid one.
 * Returns true when every listed control is valid (disabled controls count as valid).
 */
export function validateSection(form: FormGroup, section: FormSection, host: HTMLElement): boolean {
  let ok = true;
  for (const path of section.controls) {
    const c = form.get(path);
    if (!c) continue;
    c.markAllAsTouched();
    if (c.invalid) ok = false;
  }
  if (!ok) {
    setTimeout(() => host.querySelector<HTMLElement>('[aria-invalid="true"], input.ng-invalid, select.ng-invalid, textarea.ng-invalid')?.focus());
  }
  return ok;
}

/** Index of the first section that owns an invalid control, or -1. */
export function firstInvalidSection(form: FormGroup, sections: readonly FormSection[]): number {
  return sections.findIndex(s => s.controls.some(p => form.get(p)?.invalid === true));
}

/**
 * Index of the first section that owns a server field error (by the error key's top-level control), or -1.
 * Use it to show that step / tab BEFORE applying the errors: attaching a control to the DOM re-runs its validators,
 * which would otherwise wipe server errors set while the section was not rendered.
 */
export function sectionForServerErrors(err: ApiError, sections: readonly FormSection[], aliases: Record<string, string> = {}): number {
  for (const key of Object.keys(err.fieldErrors)) {
    const bare = key.replace(/^\$\.?/, '');
    const alias = Object.keys(aliases).find(a => a.toLowerCase() === bare.toLowerCase());
    const top = (alias ? aliases[alias] : fieldKeyToPath(key)[0] ?? '').split('.')[0].toLowerCase();
    const i = sections.findIndex(s => s.controls.some(c => c.split('.')[0].toLowerCase() === top));
    if (i >= 0) return i;
  }
  return -1;
}
