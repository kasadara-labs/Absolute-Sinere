import {
  ChangeDetectionStrategy, Component, ElementRef, afterNextRender, computed, inject, Injector, input, model, output, viewChild,
} from '@angular/core';
import { Icon } from './icon';

export interface StepDef { id: string; label: string; optional?: boolean; }
export type StepState = 'complete' | 'current' | 'upcoming';

const STATE_TEXT: Record<StepState, string> = { complete: 'Completed', current: 'Current step', upcoming: 'Not started' };

/**
 * Ordered step list. State is conveyed by text ("Completed" / "Current step" / "Not started"), an icon and
 * aria-current="step" - never by colour alone. Completed steps can be revisited when `navigable` is set.
 * Narrow screens show a compact "Step 2 of 5: Name" line instead of the full list.
 */
@Component({
  selector: 'app-step-indicator',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [Icon],
  template: `
    <p class="step-compact" aria-hidden="true">Step {{ current() + 1 }} of {{ steps().length }}: {{ steps()[current()]?.label }}</p>
    <ol class="step-list" [attr.aria-label]="label()">
      @for (s of steps(); track s.id; let i = $index) {
        <li class="step-item" [class]="'step-item is-' + stateOf(i)" [attr.aria-current]="i === current() ? 'step' : null">
          @if (navigable() && stateOf(i) === 'complete') {
            <button type="button" class="step-link" (click)="stepSelect.emit(i)">
              <span class="step-dot" aria-hidden="true">@if (stateOf(i) === 'complete') { <app-icon name="check" [size]="14" /> } @else { {{ i + 1 }} }</span>
              <span class="step-text"><span class="step-label">{{ s.label }}</span><span class="step-state">{{ stateText(i) }}</span></span>
            </button>
          } @else {
            <span class="step-link">
              <span class="step-dot" aria-hidden="true">@if (stateOf(i) === 'complete') { <app-icon name="check" [size]="14" /> } @else { {{ i + 1 }} }</span>
              <span class="step-text"><span class="step-label">{{ s.label }}@if (s.optional) { <span class="muted"> (optional)</span> }</span><span class="step-state">{{ stateText(i) }}</span></span>
            </span>
          }
        </li>
      }
    </ol>`,
})
export class StepIndicator {
  readonly steps = input.required<readonly StepDef[]>();
  readonly current = input.required<number>();
  readonly label = input('Progress');
  readonly navigable = input(false);
  readonly stepSelect = output<number>();

  stateOf(i: number): StepState { return i < this.current() ? 'complete' : i === this.current() ? 'current' : 'upcoming'; }
  protected stateText(i: number): string { return STATE_TEXT[this.stateOf(i)]; }
}

/**
 * Accessible wizard: step indicator, a focusable step heading, projected step content and Back / Next / Cancel.
 * The parent renders the content for `current()` and supplies `validate(index)`, which must return true before
 * Next advances (it should mark controls touched so inline errors show). The last step shows `finishLabel`.
 */
@Component({
  selector: 'app-stepper',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [StepIndicator, Icon],
  template: `
    <div class="stepper">
      <app-step-indicator [steps]="steps()" [current]="current()" [label]="label()" [navigable]="true" (stepSelect)="goTo($event)" />
      <section class="card stepper-panel" [attr.aria-labelledby]="headingId">
        <h2 class="stepper-heading" [id]="headingId" tabindex="-1" #heading>
          <span class="sr-only">Step {{ current() + 1 }} of {{ steps().length }}: </span>{{ steps()[current()]?.label }}
        </h2>
        <ng-content />
        <div class="btn-row stepper-actions">
          @if (current() > 0) {
            <button type="button" class="btn" (click)="back()" [disabled]="busy()"><app-icon name="chevronLeft" [size]="16" />Back</button>
          }
          @if (isLast()) {
            <button type="button" class="btn btn-primary" (click)="next()" [disabled]="busy()">{{ busy() ? busyLabel() : finishLabel() }}</button>
          } @else {
            <button type="button" class="btn btn-primary" (click)="next()" [disabled]="busy()">Next<app-icon name="chevronRight" [size]="16" /></button>
          }
          <button type="button" class="btn btn-ghost push-right" (click)="cancelled.emit()">Cancel</button>
        </div>
      </section>
    </div>`,
})
export class Stepper {
  private static seq = 0;
  private readonly injector = inject(Injector);
  protected readonly headingId = `stepper-h-${++Stepper.seq}`;

  readonly steps = input.required<readonly StepDef[]>();
  /** Zero-based current step (two-way: `[(current)]`). */
  readonly current = model(0);
  readonly label = input('Steps');
  readonly finishLabel = input('Finish');
  readonly busyLabel = input('Saving...');
  readonly busy = input(false);
  /** Gate for leaving step `index` forwards. */
  readonly validate = input<(index: number) => boolean>(() => true);
  readonly finished = output();
  readonly cancelled = output();

  protected readonly isLast = computed(() => this.current() >= this.steps().length - 1);
  private readonly heading = viewChild.required<ElementRef<HTMLElement>>('heading');

  next(): void {
    if (!this.validate()(this.current())) return;
    if (this.isLast()) { this.finished.emit(); return; }
    this.move(this.current() + 1);
  }

  back(): void { if (this.current() > 0) this.move(this.current() - 1); }

  /** Jump backwards to a completed step (forward jumps must go through Next so each step is validated). */
  goTo(index: number): void {
    if (index >= 0 && index < this.current()) this.move(index);
  }

  private move(index: number): void {
    this.current.set(index);
    afterNextRender(() => this.heading().nativeElement.focus(), { injector: this.injector });
  }
}
