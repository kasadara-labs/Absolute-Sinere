import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { ApiService } from '../../core/api.service';
import { loader } from '../../core/loader';
import { SHARED } from '../../shared';

/** Read-only view of the local (username + password) identity source. Configured server-side in V1. */
@Component({
  selector: 'app-local-sign-in',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <app-page-header title="Local sign-in"
      description="Local accounts are stored in this identity provider. Use them for break-glass administrators; prefer external identity providers for everyone else." />
    <app-async [state]="data.state()" [error]="data.error()" [hasValue]="!!data.value()" what="settings" (retry)="data.load()">
      @if (data.value(); as s) {
        <section class="card" aria-labelledby="ls-h">
          <h2 id="ls-h">Status</h2>
          <dl class="kv">
            <dt>Local sign-in</dt>
            <dd><app-status [value]="s.localLoginEnabled ? 'Active' : 'Disabled'" [label]="s.localLoginEnabled ? 'Enabled' : 'Disabled'" /></dd>
            <dt>Session idle timeout</dt><dd>{{ s.sessionIdleSeconds | duration }}</dd>
            <dt>Session absolute lifetime</dt><dd>{{ s.sessionAbsoluteSeconds | duration }}</dd>
          </dl>
          <p class="small muted mb-0">
            @if (s.localLoginEnabled) { The sign-in page shows the username and password form alongside external identity providers. }
            @else { The sign-in page offers external identity providers only. }
            This setting is read-only here; change it in the server configuration (appsettings or environment variables) and restart.
          </p>
        </section>
        <section class="card" aria-labelledby="ls-next">
          <h2 id="ls-next">Related</h2>
          <ul class="plain-list">
            <li><a routerLink="/federation">External identity providers</a><span class="small muted">- connect Entra ID, Okta or any OpenID Connect provider</span></li>
            <li><a routerLink="/users/idp">IdP users</a><span class="small muted">- local and federated platform operators</span></li>
            <li><a routerLink="/settings">Settings</a><span class="small muted">- all effective platform configuration</span></li>
          </ul>
        </section>
      }
    </app-async>`,
})
export class LocalSignInPage {
  private readonly api = inject(ApiService);
  protected readonly data = loader(() => this.api.settings());
}
