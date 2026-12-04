import { DOCUMENT, Injectable, inject, signal } from '@angular/core';
import { toApiError } from './api-error';
import type { SuccessCode, WarningCode } from './messages.service';

export type ThemePreference = 'light' | 'dark' | 'system';
const THEME_KEY = 'sinere.admin.theme';

/** Theme preference is the only thing this app keeps in localStorage (harmless UI preference). */
@Injectable({ providedIn: 'root' })
export class ThemeService {
  private readonly doc = inject(DOCUMENT);
  readonly preference = signal<ThemePreference>(this.read());

  constructor() { this.apply(this.preference()); }

  set(pref: ThemePreference): void {
    this.preference.set(pref);
    try { localStorage.setItem(THEME_KEY, pref); } catch { /* storage unavailable: preference lasts for this page only */ }
    this.apply(pref);
  }

  private read(): ThemePreference {
    try {
      const v = localStorage.getItem(THEME_KEY);
      return v === 'light' || v === 'dark' ? v : 'system';
    } catch { return 'system'; }
  }

  private apply(pref: ThemePreference): void {
    const root = this.doc.documentElement;
    if (pref === 'system') root.removeAttribute('data-theme');
    else root.setAttribute('data-theme', pref);
  }
}

export type ToastTone = 'success' | 'info' | 'warning' | 'error';
export interface Toast { id: number; code: string; message: string; tone: ToastTone; }

/**
 * Lightweight, non-blocking notifications announced through a polite live region. Every toast carries a message
 * dictionary code (S/W/I/E + 4 digits) so users can report it and admins can look it up on the Message codes page.
 */
@Injectable({ providedIn: 'root' })
export class ToastService {
  readonly toasts = signal<Toast[]>([]);
  private seq = 0;

  success(code: SuccessCode, message: string): void { this.push(code, message, 'success'); }
  warning(code: WarningCode, message: string): void { this.push(code, message, 'warning', 8000); }
  info(code: string, message: string): void { this.push(code, message, 'info'); }

  /** Shows a failed request (or any thrown value) with its problem+json code; falls back to E9001. */
  error(error: unknown): void {
    const err = toApiError(error);
    this.push(err.code, err.userMessage, 'error', 10000);
  }

  dismiss(id: number): void { this.toasts.update(list => list.filter(t => t.id !== id)); }

  private push(code: string, message: string, tone: ToastTone, ttl = 6000): void {
    const id = ++this.seq;
    this.toasts.update(list => [...list.slice(-3), { id, code, message, tone }]);
    setTimeout(() => this.dismiss(id), ttl);
  }
}

export interface ConfirmOptions {
  title: string;
  message: string;
  confirmLabel: string;
  /** Destructive styling; Cancel receives initial focus. */
  danger?: boolean;
  /** Optional message dictionary code shown with the title (e.g. W5002). */
  code?: string;
  /** When set, the user must type this exact text to enable the confirm button. */
  requireText?: string;
}
interface PendingConfirm extends ConfirmOptions { resolve: (ok: boolean) => void; }

/** Promise-based confirmation rendered by <app-confirm-host> (native <dialog class="modal">). */
@Injectable({ providedIn: 'root' })
export class ConfirmService {
  readonly pending = signal<PendingConfirm | null>(null);

  confirm(options: ConfirmOptions): Promise<boolean> {
    this.pending()?.resolve(false);
    return new Promise<boolean>(resolve => this.pending.set({ ...options, resolve }));
  }

  close(ok: boolean): void {
    const p = this.pending();
    this.pending.set(null);
    p?.resolve(ok);
  }
}
