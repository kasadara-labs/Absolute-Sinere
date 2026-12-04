import { Injectable, inject } from '@angular/core';
import { ApiService } from '../../core/api.service';
import { toApiError } from '../../core/api-error';
import { ApplicationInfo } from '../../core/models';
import { ConfirmService, ToastService } from '../../core/ui.services';

/** Enable/disable/delete flows shared by the application list and detail pages. */
@Injectable()
export class ApplicationActions {
  private readonly api = inject(ApiService);
  private readonly confirm = inject(ConfirmService);
  private readonly toast = inject(ToastService);

  async toggle(app: ApplicationInfo, done: () => void): Promise<void> {
    const enable = app.status !== 'Active';
    if (!enable) {
      const ok = await this.confirm.confirm({
        title: `Disable ${app.name}?`,
        message: 'Sign-ins and token requests for all clients, SAML service providers and API keys of this application will be refused until it is enabled again.',
        confirmLabel: 'Disable application',
        danger: true,
      });
      if (!ok) return;
    }
    this.api.applications.setEnabled(app.id, enable).subscribe({
      next: () => { this.toast.success(enable ? 'S5004' : 'S5005', `${app.name} ${enable ? 'enabled' : 'disabled'}.`); done(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }

  async remove(app: ApplicationInfo, done: () => void): Promise<void> {
    const ok = await this.confirm.confirm({
      title: `Delete ${app.name}?`,
      message: `This permanently deletes the application. It currently has ${app.clientCount} client(s), ${app.samlCount} SAML service provider(s) and ${app.roleCount} role(s); integrations using them will stop working. This cannot be undone.`,
      confirmLabel: 'Delete application',
      danger: true,
      requireText: app.name,
    });
    if (!ok) return;
    this.api.applications.delete(app.id).subscribe({
      next: () => { this.toast.success('S5003', `${app.name} deleted.`); done(); },
      error: (e: unknown) => this.toast.error(e),
    });
  }
}
