import { Injectable, computed, inject, signal } from '@angular/core';
import { ApiService } from './api.service';
import { ApiError, toApiError } from './api-error';
import { Me } from './models';

export type SessionState = 'loading' | 'ready' | 'forbidden' | 'error';

/** Signed-in administrator. `canWrite` only hides UI; the server enforces authorization on every call. */
@Injectable({ providedIn: 'root' })
export class SessionService {
  private readonly api = inject(ApiService);
  readonly state = signal<SessionState>('loading');
  readonly me = signal<Me | null>(null);
  readonly error = signal<ApiError | null>(null);
  readonly canWrite = computed(() => this.me()?.canWrite === true);
  /** The server can email invite and reset links (Sinere:Email configured). */
  readonly emailEnabled = computed(() => this.me()?.emailEnabled === true);

  load(): void {
    this.state.set('loading');
    this.api.me().subscribe({
      next: me => { this.me.set(me); this.state.set('ready'); },
      error: (e: unknown) => {
        const err = toApiError(e);
        this.error.set(err);
        // 401 is handled by the interceptor (full-page redirect); keep the loading screen meanwhile.
        if (err.kind === 'unauthorized') return;
        this.state.set(err.kind === 'forbidden' ? 'forbidden' : 'error');
      },
    });
  }
}
