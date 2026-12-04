import { ChangeDetectionStrategy, Component, ElementRef, effect, inject, signal, viewChild } from '@angular/core';
import { ConfirmService, ToastService } from '../core/ui.services';
import { Icon } from '../shared/icon';

/** Renders ConfirmService requests in a native modal dialog (focus trap, Escape = cancel, focus restored). */
@Component({
  selector: 'app-confirm-host',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [Icon],
  template: `
    <dialog class="modal" #dlg aria-labelledby="confirm-title" aria-describedby="confirm-message" (cancel)="onCancel($event)">
      @if (svc.pending(); as p) {
        <form method="dialog" (submit)="$event.preventDefault(); accept()">
          <h2 id="confirm-title" class="dialog-title">
            @if (p.danger) { <app-icon name="alert" class="text-error" /> }
            @if (p.code) { <span class="msg-code">{{ p.code }}</span> }
            {{ p.title }}
          </h2>
          <p id="confirm-message">{{ p.message }}</p>
          @if (p.requireText) {
            <div class="field">
              <label for="confirm-text">Type <strong class="mono">{{ p.requireText }}</strong> to confirm</label>
              <input id="confirm-text" class="input" autocomplete="off" spellcheck="false" [value]="typed()" (input)="onType($event)" />
            </div>
          }
          <div class="btn-row dialog-actions">
            <button type="button" class="btn" #cancelBtn (click)="svc.close(false)">Cancel</button>
            <button type="submit" class="btn" #okBtn [class.btn-danger]="p.danger" [class.btn-primary]="!p.danger"
              [disabled]="!!p.requireText && typed() !== p.requireText">{{ p.confirmLabel }}</button>
          </div>
        </form>
      }
    </dialog>`,
})
export class ConfirmHost {
  protected readonly svc = inject(ConfirmService);
  protected readonly typed = signal('');
  private readonly dlg = viewChild.required<ElementRef<HTMLDialogElement>>('dlg');
  private readonly cancelBtn = viewChild<ElementRef<HTMLButtonElement>>('cancelBtn');
  private readonly okBtn = viewChild<ElementRef<HTMLButtonElement>>('okBtn');
  private opener: HTMLElement | null = null;

  constructor() {
    effect(() => {
      const p = this.svc.pending();
      const d = this.dlg().nativeElement;
      if (p && !d.open) {
        this.typed.set('');
        this.opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        d.showModal();
        // Destructive confirmations start on Cancel so Enter never destroys by accident.
        queueMicrotask(() => {
          const target = p.danger || p.requireText ? this.cancelBtn() : this.okBtn();
          (p.requireText ? d.querySelector<HTMLInputElement>('#confirm-text') : target?.nativeElement)?.focus();
        });
      } else if (!p && d.open) {
        d.close();
        this.opener?.focus();
        this.opener = null;
      }
    });
  }

  protected onType(e: Event): void { this.typed.set(e.target instanceof HTMLInputElement ? e.target.value : ''); }

  protected onCancel(e: Event): void { e.preventDefault(); this.svc.close(false); }

  protected accept(): void {
    const p = this.svc.pending();
    if (p?.requireText && this.typed() !== p.requireText) return;
    this.svc.close(true);
  }
}

@Component({
  selector: 'app-toast-host',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [Icon],
  template: `
    <div class="toast-region" aria-live="polite" aria-atomic="false" role="status">
      @for (t of svc.toasts(); track t.id) {
        <div class="toast" [class]="'toast toast-' + t.tone">
          <app-icon [name]="t.tone === 'success' ? 'check' : t.tone === 'info' ? 'info' : 'alert'" />
          <span><strong class="msg-code">{{ t.code }}</strong> {{ t.message }}</span>
          <button type="button" class="btn btn-ghost btn-sm" (click)="svc.dismiss(t.id)" aria-label="Dismiss notification"><app-icon name="close" [size]="16" /></button>
        </div>
      }
    </div>`,
})
export class ToastHost {
  protected readonly svc = inject(ToastService);
}
