import { Injectable, computed, inject, signal } from '@angular/core';
import { ApiService } from './api.service';
import { ApiError, toApiError } from './api-error';
import { MessageInfo, MessageSeverity } from './models';

/** Success codes the UI chooses per operation (contract v1.1 section 1). */
export type SuccessCode =
  | 'S5001' | 'S5002' | 'S5003' | 'S5004' | 'S5005' | 'S5006' | 'S5007' | 'S5008' | 'S5009' | 'S5010' | 'S5011' | 'S5012' | 'S5013' | 'S5014'
  | 'S5015' | 'S5016' | 'S5017' | 'S5018' | 'S5019' | 'S6001';
export type WarningCode = 'W5001' | 'W5002' | 'W5003' | 'W5004';

/** Built-in titles so codes read well before (or without) the dictionary download. Server dictionary wins. */
const FALLBACK_TITLES: Readonly<Record<string, string>> = {
  E5001: 'Check the highlighted fields', E5002: 'Not found', E5003: 'Permission denied', E5004: 'Conflict with existing data',
  E5005: 'Request expired - reload the page', E5006: 'Last administrator', E5007: 'Built-in item cannot be changed', E5008: 'Import has errors', E5009: 'Not a local account',
  E9001: 'Unexpected error', E9002: 'Too many requests',
  S5001: 'Saved', S5002: 'Created', S5003: 'Deleted', S5004: 'Enabled', S5005: 'Disabled', S5006: 'Secret created', S5007: 'Revoked',
  S5008: 'Key activated', S5009: 'Key retired', S5010: 'Copied', S5011: 'Rotated', S5012: 'Bulk created', S5013: 'Invite link created',
  S5014: 'Reset link created', S5015: 'Account locked', S5016: 'Account unlocked', S5017: 'Import finished', S5018: 'Permissions saved', S5019: 'Link emailed',
  S6001: 'Connection test passed',
  W5001: 'Read-only access', W5002: 'Unsaved changes', W5003: 'Shown only once', W5004: 'Link is a secret',
};

export function severityOf(code: string): MessageSeverity {
  switch (code.charAt(0)) {
    case 'E': return 'Error';
    case 'W': return 'Warning';
    case 'S': return 'Success';
    default: return 'Info';
  }
}

/** Message dictionary (GET /api/admin/messages), loaded once per page load and cached in memory. */
@Injectable({ providedIn: 'root' })
export class MessageCatalog {
  private readonly api = inject(ApiService);
  private readonly list = signal<MessageInfo[] | null>(null);
  private readonly loadError = signal<ApiError | null>(null);
  private requested = false;

  readonly messages = this.list.asReadonly();
  readonly error = this.loadError.asReadonly();
  private readonly byCode = computed(() => new Map((this.list() ?? []).map(m => [m.code, m])));

  /** Starts the one-time download; safe to call repeatedly. */
  ensureLoaded(force = false): void {
    if (this.requested && !force) return;
    this.requested = true;
    this.loadError.set(null);
    this.api.messages().subscribe({
      next: m => this.list.set(m),
      error: (e: unknown) => { this.requested = false; this.loadError.set(toApiError(e)); },
    });
  }

  /** Pure read (safe in templates); call ensureLoaded() from a constructor or effect to trigger the download. */
  lookup(code: string): MessageInfo | undefined { return this.byCode().get(code); }

  title(code: string): string { return this.lookup(code)?.title ?? FALLBACK_TITLES[code] ?? 'Unexpected error'; }

  resolution(code: string): string | undefined { return this.lookup(code)?.resolution; }

  /** "E5001 - Check the highlighted fields" */
  headline(code: string): string { return `${code} - ${this.title(code)}`; }
}
