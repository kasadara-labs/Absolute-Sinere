import { ChangeDetectionStrategy, Component } from '@angular/core';
import { RouterLink } from '@angular/router';

@Component({
  selector: 'app-not-found',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [RouterLink],
  template: `
    <div class="card state-panel">
      <h1 tabindex="-1">Page not found</h1>
      <p class="muted">The address does not match any admin page.</p>
      <a class="btn btn-primary" routerLink="/dashboard">Go to dashboard</a>
    </div>`,
})
export class NotFoundPage {}
