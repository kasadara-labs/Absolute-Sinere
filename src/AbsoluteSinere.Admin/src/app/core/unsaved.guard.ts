import { inject } from '@angular/core';
import { CanDeactivateFn } from '@angular/router';
import { ConfirmService } from './ui.services';

export interface HasUnsavedChanges { hasUnsavedChanges(): boolean; }

/** Prompts before leaving an editor with unsaved edits. */
export const unsavedChangesGuard: CanDeactivateFn<HasUnsavedChanges> = component => {
  if (!component.hasUnsavedChanges()) return true;
  return inject(ConfirmService).confirm({
    code: 'W5002',
    title: 'Discard unsaved changes?',
    message: 'You have changes that have not been saved. Leaving this page will discard them.',
    confirmLabel: 'Discard changes',
    danger: true,
  });
};
