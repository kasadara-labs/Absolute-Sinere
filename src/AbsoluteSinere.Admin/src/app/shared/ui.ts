import {
  AfterViewInit, ChangeDetectionStrategy, Component, Directive, ElementRef, OnDestroy, computed, effect, inject, input, output, signal,
  viewChild,
} from '@angular/core';
import { NgControl } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { ApiError } from '../core/api-error';
import { FormProblem } from '../core/forms';
import { MessageCatalog } from '../core/messages.service';
import { LoadState } from '../core/loader';
import { ToastService } from '../core/ui.services';
import { controlErrorMessage } from '../core/validators';
import { Icon, IconName } from './icon';

type Tone = 'success' | 'warning' | 'error' | 'info' | 'neutral';
const TONES: Record<string, Tone> = {
  active: 'success', success: 'success', approved: 'success', consumed: 'info', completed: 'success', ok: 'success',
  disabled: 'neutral', retired: 'neutral', inactive: 'neutral',
  revoked: 'error', failure: 'error', failed: 'error', denied: 'error', rejected: 'error',
  pending: 'info', info: 'info', scanned: 'info', authorized: 'success',
  retiring: 'warning', expired: 'warning', expiring: 'warning',
};
const TONE_ICON: Record<Tone, IconName> = { success: 'check', warning: 'alert', error: 'close', info: 'info', neutral: 'dot' };

/** Status pill: colour is never the only signal (text + icon). */
@Component({
  selector: 'app-status',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [Icon],
  template: `<span [class]="'badge badge-' + resolvedTone()"><app-icon [name]="icon()" [size]="12" />{{ label() || value() }}</span>`,
})
export class StatusBadge {
  readonly value = input.required<string>();
  readonly label = input<string>();
  /** Override automatic tone mapping. */
  readonly tone = input<Tone>();
  protected readonly resolvedTone = computed<Tone>(() => this.tone() ?? TONES[this.value().toLowerCase()] ?? 'neutral');
  protected readonly icon = computed(() => TONE_ICON[this.resolvedTone()]);
}

@Component({
  selector: 'app-page-header',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [RouterLink, Icon],
  template: `
    @if (backLink(); as link) {
      <a class="back-link small" [routerLink]="link"><app-icon name="chevronLeft" [size]="16" />{{ backLabel() }}</a>
    }
    <div class="page-header">
      <div>
        <h1 tabindex="-1" class="page-title">{{ title() }}</h1>
        @if (description()) { <p>{{ description() }}</p> }
        <ng-content select="[meta]" />
      </div>
      <div class="btn-row"><ng-content /></div>
    </div>`,
})
export class PageHeader {
  readonly title = input.required<string>();
  readonly description = input<string>();
  readonly backLink = input<string | readonly string[]>();
  readonly backLabel = input('Back');
}

/** Copies text with an explicit, accessible confirmation. */
@Component({
  selector: 'app-copy-button',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [Icon],
  template: `
    <button type="button" class="btn btn-sm" [class.btn-ghost]="ghost()" (click)="copy()" [attr.aria-label]="copied() ? 'Copied' : label()">
      <app-icon [name]="copied() ? 'check' : 'copy'" [size]="16" />
      @if (!iconOnly()) { <span>{{ copied() ? 'Copied' : text() }}</span> }
    </button>
    <span class="sr-only" aria-live="polite">{{ copied() ? 'Copied to clipboard' : '' }}</span>`,
})
export class CopyButton implements OnDestroy {
  private readonly toast = inject(ToastService);
  readonly value = input.required<string>();
  readonly label = input('Copy to clipboard');
  readonly text = input('Copy');
  readonly iconOnly = input(false);
  readonly ghost = input(false);
  protected readonly copied = signal(false);
  private timer?: ReturnType<typeof setTimeout>;

  async copy(): Promise<void> {
    try {
      if (!navigator.clipboard) throw new Error('Clipboard API unavailable');
      await navigator.clipboard.writeText(this.value());
      this.copied.set(true);
      clearTimeout(this.timer);
      this.timer = setTimeout(() => this.copied.set(false), 2000);
    } catch {
      this.toast.error('Copy is not available in this browser context. Select the text and copy it manually.');
    }
  }

  ngOnDestroy(): void { clearTimeout(this.timer); }
}

/** Copyable value row for integration summaries. */
@Component({
  selector: 'app-copy-field',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [CopyButton],
  template: `<div class="copy-field"><code class="mono">{{ value() }}</code><app-copy-button [value]="value()" [label]="'Copy ' + label()" [iconOnly]="true" [ghost]="true" /></div>`,
})
export class CopyField {
  readonly value = input.required<string>();
  readonly label = input.required<string>();
}

/** Error / permission-denied / not-found presentation for a failed load. */
@Component({
  selector: 'app-error-state',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [Icon],
  template: `
    @switch (error().kind) {
      @case ('forbidden') {
        <div class="card state-panel" role="status">
          <app-icon name="lock" [size]="32" />
          <h2><span class="msg-code">{{ error().code }}</span> Permission denied</h2>
          <p class="muted">Your account does not have the role required for this area. Reading requires
            <code>platform.auditor</code> or <code>platform.admin</code>; changes require <code>platform.admin</code>.</p>
        </div>
      }
      @case ('notFound') {
        <div class="card state-panel" role="status">
          <app-icon name="search" [size]="32" />
          <h2><span class="msg-code">{{ error().code }}</span> Not found</h2>
          <p class="muted">This item does not exist or was deleted.</p>
        </div>
      }
      @default {
        <div class="alert alert-error" role="alert">
          <app-icon name="alert" />
          <div><strong><span class="msg-code">{{ error().code }}</span> Could not load {{ what() }}</strong>{{ error().userMessage }}
            @if (catalog.resolution(error().code); as r) { <div class="small mt-2">What to do: {{ r }}</div> }
            <div class="btn-row mt-2"><button type="button" class="btn btn-sm" (click)="retry.emit()"><app-icon name="refresh" [size]="16" />Retry</button></div>
          </div>
        </div>
      }
    }`,
})
export class ErrorState {
  protected readonly catalog = inject(MessageCatalog);
  constructor() { this.catalog.ensureLoaded(); }
  readonly error = input.required<ApiError>();
  readonly what = input('data');
  readonly retry = output();
}

/** Loading -> error -> content wrapper for single-resource pages. */
@Component({
  selector: 'app-async',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [ErrorState],
  template: `
    @if (error(); as e) {
      <app-error-state [error]="e" [what]="what()" (retry)="retry.emit()" />
    } @else if (state() === 'loading' && !hasValue()) {
      <div class="loading-block" role="status" aria-live="polite"><span class="spinner" aria-hidden="true"></span>Loading {{ what() }}...</div>
    }
    @if (showContent()) { <ng-content /> }`,
})
export class AsyncState {
  readonly state = input.required<LoadState>();
  readonly error = input<ApiError | undefined>();
  readonly hasValue = input.required<boolean>();
  readonly what = input('data');
  readonly retry = output();
  protected readonly showContent = computed(() => {
    const kind = this.error()?.kind;
    return this.hasValue() && (kind === undefined || kind === 'network' || kind === 'server' || kind === 'unknown');
  });
}

let fieldSeq = 0;

/** Label + hint + inline error wrapper; pair with [appControl] on the native control. */
@Component({
  selector: 'app-field',
  // Reads (non-signal) reactive-form control state, so it must be checked whenever its parent is.
  changeDetection: ChangeDetectionStrategy.Eager,
  imports: [Icon],
  host: { class: 'field' },
  template: `
    <label [attr.for]="id">{{ label() }}@if (required()) {<span class="req" aria-hidden="true"> *</span>}@if (optional()) {<span class="muted small"> (optional)</span>}</label>
    <ng-content />
    @if (hint()) { <span class="hint" [id]="id + '-hint'">{{ hint() }}</span> }
    @if (errorText(); as e) { <span class="error-text" [id]="id + '-error'"><app-icon name="alert" [size]="14" /> {{ e }}</span> }`,
})
export class Field {
  readonly label = input.required<string>();
  readonly hint = input<string>();
  readonly required = input(false);
  readonly optional = input(false);
  readonly id = `f${++fieldSeq}`;
  control?: NgControl;

  errorText(): string | null {
    const c = this.control;
    if (!c || !(c.touched || c.dirty) || !c.errors) return null;
    return controlErrorMessage(c.errors, this.label());
  }

  describedBy(): string | null {
    const ids = [this.hint() ? `${this.id}-hint` : '', this.errorText() ? `${this.id}-error` : ''].filter(Boolean);
    return ids.length ? ids.join(' ') : null;
  }
}

@Directive({
  selector: '[appControl]',
  host: {
    '[id]': 'field.id',
    '[attr.aria-describedby]': 'field.describedBy()',
    '[attr.aria-invalid]': 'field.errorText() ? "true" : null',
    '[attr.aria-required]': 'field.required() ? "true" : null',
  },
})
export class FieldControl {
  protected readonly field = inject(Field);
  constructor() {
    const ctrl = inject(NgControl, { self: true, optional: true });
    if (ctrl) this.field.control = ctrl;
  }
}

/** One-time secret reveal: shown once, copy affordance, explicit acknowledgment. Value lives only in memory. */
@Component({
  selector: 'app-secret-reveal',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [CopyButton, Icon],
  template: `
    <section class="card reveal-card" tabindex="-1" #region [attr.aria-labelledby]="'reveal-title-' + uid">
      <h2 [id]="'reveal-title-' + uid">{{ title() }}</h2>
      <div class="alert alert-warning" role="alert">
        <app-icon name="alert" />
        <div><strong>Copy it now - it will not be shown again.</strong>
          Store it in a secret manager. Only a hash is kept; if it is lost you must create a new one.</div>
      </div>
      <p class="label" [id]="'reveal-label-' + uid">{{ label() }}</p>
      <div class="secret-reveal" [attr.aria-labelledby]="'reveal-label-' + uid">{{ secret() }}</div>
      <div class="btn-row mt-3"><app-copy-button [value]="secret()" [label]="'Copy ' + label()" [text]="'Copy ' + label()" /></div>
      <label class="check mt-4"><input type="checkbox" [checked]="ack()" (change)="ack.set(!ack())" /> I have stored it securely</label>
      <button type="button" class="btn btn-primary" [disabled]="!ack()" (click)="done.emit()">Done</button>
    </section>`,
})
export class SecretReveal implements AfterViewInit {
  private static seq = 0;
  readonly uid = ++SecretReveal.seq;
  readonly secret = input.required<string>();
  readonly label = input('Secret');
  readonly title = input('Secret created');
  readonly done = output();
  protected readonly ack = signal(false);
  private readonly region = viewChild.required<ElementRef<HTMLElement>>('region');

  ngAfterViewInit(): void { this.region().nativeElement.focus(); }
}

/** Accessible pagination controls. */
@Component({
  selector: 'app-pager',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [Icon],
  template: `
    @if (total() > 0) {
      <nav class="pager" aria-label="Pagination">
        <span class="muted small num">Showing {{ from() }}-{{ to() }} of {{ total() }}</span>
        <div class="btn-row">
          <button type="button" class="btn btn-sm" [disabled]="page() <= 1" (click)="pageChange.emit(page() - 1)">
            <app-icon name="chevronLeft" [size]="16" />Previous</button>
          <span class="small num" aria-current="page">Page {{ page() }} of {{ pages() }}</span>
          <button type="button" class="btn btn-sm" [disabled]="page() >= pages()" (click)="pageChange.emit(page() + 1)">
            Next<app-icon name="chevronRight" [size]="16" /></button>
        </div>
      </nav>
    }`,
})
export class Pager {
  readonly total = input.required<number>();
  readonly page = input.required<number>();
  readonly pageSize = input.required<number>();
  readonly pageChange = output<number>();
  protected readonly pages = computed(() => Math.max(1, Math.ceil(this.total() / Math.max(1, this.pageSize()))));
  protected readonly from = computed(() => (this.page() - 1) * this.pageSize() + 1);
  protected readonly to = computed(() => Math.min(this.total(), this.page() * this.pageSize()));
}

/** Side drawer built on the native modal <dialog> (focus trap, Escape, inert background). */
@Component({
  selector: 'app-drawer',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [Icon],
  template: `
    <dialog class="modal drawer" #dlg [attr.aria-labelledby]="'drawer-title-' + uid" (close)="onClose()">
      <div class="card-header">
        <h2 [id]="'drawer-title-' + uid">{{ title() }}</h2>
        <button type="button" class="btn btn-ghost btn-sm" (click)="dlg.close()" aria-label="Close details"><app-icon name="close" /></button>
      </div>
      <ng-content />
    </dialog>`,
})
export class Drawer {
  private static seq = 0;
  readonly uid = ++Drawer.seq;
  readonly title = input.required<string>();
  readonly open = input(false);
  readonly closed = output();
  private readonly dlg = viewChild.required<ElementRef<HTMLDialogElement>>('dlg');
  private opener: HTMLElement | null = null;

  constructor() {
    effect(() => {
      const d = this.dlg().nativeElement;
      if (this.open() && !d.open) {
        this.opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        d.showModal();
      } else if (!this.open() && d.open) {
        d.close();
      }
    });
  }

  protected onClose(): void {
    this.closed.emit();
    this.opener?.focus();
  }
}

/** Form-level error summary (server problems that do not belong to a single field). */
@Component({
  selector: 'app-form-errors',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [Icon],
  template: `
    @if (problem(); as p) {
      <div class="alert alert-error" role="alert"><app-icon name="alert" />
        <div><strong><span class="msg-code">{{ p.code }}</span> {{ catalog.title(p.code) }}</strong>
          @for (m of p.messages; track $index) { <div>{{ m }}</div> }
          @if (catalog.resolution(p.code); as r) { <div class="small mt-2">What to do: {{ r }}</div> }
        </div></div>
    }`,
})
export class FormErrors {
  protected readonly catalog = inject(MessageCatalog);
  constructor() { this.catalog.ensureLoaded(); }
  /** Null hides the alert. */
  readonly problem = input.required<FormProblem | null>();
}

export interface TabDef { id: string; label: string; count?: number | null; }

/** WAI-ARIA tabs (automatic activation, Left/Right/Home/End). Parent renders panels with id `${prefix}-panel-${id}`. */
@Component({
  selector: 'app-tabs',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="tabs" role="tablist" [attr.aria-label]="label()" (keydown)="onKey($event)">
      @for (t of tabs(); track t.id) {
        <button type="button" role="tab" [id]="prefix() + '-tab-' + t.id" [attr.aria-selected]="t.id === selected()"
          [attr.aria-controls]="prefix() + '-panel-' + t.id" [attr.tabindex]="t.id === selected() ? 0 : -1" (click)="select(t.id)">
          {{ t.label }}@if (t.count !== undefined && t.count !== null) { <span class="badge tab-count">{{ t.count }}</span> }
        </button>
      }
    </div>`,
})
export class Tabs {
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  readonly tabs = input.required<readonly TabDef[]>();
  readonly label = input.required<string>();
  readonly prefix = input('tabs');
  readonly selected = input.required<string>();
  readonly selectedChange = output<string>();

  protected select(id: string): void { this.selectedChange.emit(id); }

  protected onKey(e: KeyboardEvent): void {
    const ids = this.tabs().map(t => t.id);
    const i = ids.indexOf(this.selected());
    let next = -1;
    if (e.key === 'ArrowRight') next = (i + 1) % ids.length;
    else if (e.key === 'ArrowLeft') next = (i - 1 + ids.length) % ids.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = ids.length - 1;
    if (next < 0) return;
    e.preventDefault();
    this.select(ids[next]);
    setTimeout(() => this.host.nativeElement.querySelector<HTMLElement>(`#${CSS.escape(this.prefix() + '-tab-' + ids[next])}`)?.focus());
  }
}
