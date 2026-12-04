import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { ApiService } from '../../core/api.service';
import { loader } from '../../core/loader';
import { SessionService } from '../../core/session.service';
import { SHARED } from '../../shared';

@Component({
  selector: 'app-settings',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED],
  template: `
    <app-page-header title="Settings" description="Effective platform configuration. Read-only in V1 - change it through appsettings or environment variables and restart." />
    <app-async [state]="data.state()" [error]="data.error()" [hasValue]="!!data.value()" what="settings" (retry)="data.load()">
      @if (data.value(); as s) {
        <div class="grid-2">
          <section class="card" aria-labelledby="ep-h">
            <h2 id="ep-h">Endpoints</h2>
            <dl class="kv kv-stacked">
              <dt>Issuer</dt><dd><app-copy-field [value]="s.issuer" label="issuer" /></dd>
              <dt>OpenID discovery</dt><dd><app-copy-field [value]="s.discoveryUrl" label="discovery URL" /></dd>
              <dt>JWKS</dt><dd><app-copy-field [value]="s.jwksUrl" label="JWKS URL" /></dd>
              <dt>SAML IdP metadata</dt><dd><app-copy-field [value]="s.samlMetadataUrl" label="SAML metadata URL" /></dd>
            </dl>
          </section>
          <section class="card" aria-labelledby="pl-h">
            <h2 id="pl-h">Platform</h2>
            <dl class="kv">
              <dt>Version</dt><dd class="mono">{{ s.version }}</dd>
              <dt>Local sign-in</dt><dd><app-status [value]="s.localLoginEnabled ? 'Active' : 'Disabled'" [label]="s.localLoginEnabled ? 'Enabled' : 'Disabled'" /></dd>
              <dt>Signed in as</dt><dd>{{ session.me()?.name }} <span class="small muted">({{ session.me()?.roles?.join(', ') }})</span></dd>
            </dl>
          </section>
        </div>
        <div class="grid-2">
          <section class="card" aria-labelledby="tok-h">
            <h2 id="tok-h">Token lifetimes (defaults)</h2>
            <dl class="kv">
              <dt>Access token</dt><dd>{{ s.accessTokenLifetimeSeconds | duration }}</dd>
              <dt>ID token</dt><dd>{{ s.idTokenLifetimeSeconds | duration }}</dd>
              <dt>Refresh token (absolute)</dt><dd>{{ s.refreshTokenLifetimeSeconds | duration }}</dd>
              <dt>Refresh token (idle)</dt><dd>{{ s.refreshTokenIdleSeconds | duration }}</dd>
            </dl>
            <p class="small muted mb-0">Individual clients can override these in the client editor.</p>
          </section>
          <section class="card" aria-labelledby="ses-h">
            <h2 id="ses-h">Sessions, device code &amp; QR</h2>
            <dl class="kv">
              <dt>Session idle timeout</dt><dd>{{ s.sessionIdleSeconds | duration }}</dd>
              <dt>Session absolute lifetime</dt><dd>{{ s.sessionAbsoluteSeconds | duration }}</dd>
              <dt>Device code lifetime</dt><dd>{{ s.deviceCodeLifetimeSeconds | duration }}</dd>
              <dt>Device polling interval</dt><dd>{{ s.deviceCodeIntervalSeconds | duration }}</dd>
              <dt>QR challenge lifetime</dt><dd>{{ s.qrChallengeLifetimeSeconds | duration }}</dd>
            </dl>
          </section>
        </div>
      }
    </app-async>`,
})
export class SettingsPage {
  private readonly api = inject(ApiService);
  protected readonly session = inject(SessionService);
  protected readonly data = loader(() => this.api.settings());
}
