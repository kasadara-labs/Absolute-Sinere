import {
  ChangeDetectionStrategy, ChangeDetectorRef, Component, DestroyRef, ElementRef, computed, effect, inject, input, output, signal, viewChild,
} from '@angular/core';
import { ControlValueAccessor, NgControl } from '@angular/forms';
import { Observable, Subject, Subscription, catchError, debounceTime, of, switchMap } from 'rxjs';
import { Field } from './ui';
import { Icon } from './icon';

/** One choice. `id` is the stored value; `label` is what the user types against; `detail` is a muted second line. */
export interface TypeaheadOption { id: string; label: string; detail?: string; group?: string; disabled?: boolean; }

interface Segment { text: string; hit: boolean; }
interface Shown { option: TypeaheadOption; parts: Segment[]; }

const MAX_SHOWN = 50;

/**
 * Select-only typeahead following the WAI-ARIA 1.2 combobox pattern (list autocomplete, manual selection).
 * - Local mode: pass `options`; filtering is client-side (word prefix first, then substring; label and detail).
 * - Remote mode: pass `search` (called after `minChars`, debounced); pass `selectedLabel` to display an existing value.
 * Works with reactive forms (formControlName) and inside <app-field> (label, hint, error wiring), or standalone via
 * [value] / (valueChange). Typed text that is not chosen from the list never becomes the value: on blur the input
 * reverts to the selected option's label.
 */
@Component({
  selector: 'app-typeahead',
  // Reads (non-signal) reactive-form validity through the parent <app-field> for aria-invalid / aria-describedby,
  // so it must be checked whenever its parent is (same as Field).
  changeDetection: ChangeDetectionStrategy.Eager,
  imports: [Icon],
  host: { class: 'combobox typeahead' },
  template: `
    <div class="typeahead-box">
      <input #box [id]="inputId" class="input" type="text" role="combobox" autocomplete="off" spellcheck="false"
        aria-autocomplete="list" [attr.aria-expanded]="open()" [attr.aria-controls]="inputId + '-list'"
        [attr.aria-activedescendant]="open() && active() >= 0 ? inputId + '-opt-' + active() : null"
        [attr.aria-label]="field || inputIdOverride() ? null : (ariaLabel() || placeholder())"
        [attr.aria-describedby]="field?.describedBy() ?? null"
        [attr.aria-invalid]="field?.errorText() ? 'true' : null"
        [attr.aria-required]="field?.required() ? 'true' : null"
        [placeholder]="placeholder()" [disabled]="isDisabled()" [value]="text()"
        (input)="onInput($event)" (keydown)="onKey($event)" (focus)="onFocus()" (blur)="onBlur()" (click)="openList()" />
      @if (value() && clearable() && !isDisabled()) {
        <button type="button" tabindex="-1" class="typeahead-clear btn btn-ghost btn-sm" (mousedown)="$event.preventDefault()" (click)="clear()"
          [attr.aria-label]="'Clear ' + (ariaLabel() || field?.label() || 'selection')"><app-icon name="close" [size]="14" /></button>
      } @else {
        <span class="typeahead-caret" aria-hidden="true"><app-icon name="search" [size]="14" /></span>
      }
    </div>
    @if (open()) {
      <ul class="listbox" role="listbox" [id]="inputId + '-list'" [attr.aria-label]="(ariaLabel() || field?.label() || 'Options') + ' suggestions'">
        @if (searching()) { <li class="listbox-note" role="presentation">Searching...</li> }
        @else if (failed()) { <li class="listbox-note" role="presentation">Search failed. Try again.</li> }
        @else if (needMore()) { <li class="listbox-note" role="presentation">Type at least {{ minChars() }} characters.</li> }
        @else if (!shown().length) { <li class="listbox-note" role="presentation">{{ emptyText() }}</li> }
        @for (s of shown(); track s.option.id; let i = $index) {
          @if (s.option.group && (i === 0 || shown()[i - 1].option.group !== s.option.group)) {
            <li class="listbox-group" role="presentation">{{ s.option.group }}</li>
          }
          <li role="option" [id]="inputId + '-opt-' + i" [attr.aria-selected]="s.option.id === value()" [attr.aria-disabled]="s.option.disabled ? 'true' : null"
            [class.active]="i === active()" [class.selected]="s.option.id === value()" (mousedown)="$event.preventDefault()" (click)="choose(s.option)"
            (mousemove)="active.set(i)">
            <span class="typeahead-text"><span class="typeahead-label">@for (p of s.parts; track $index){<span [class.hit]="p.hit">{{ p.text }}</span>}</span>
              @if (s.option.detail) { <span class="small muted">{{ s.option.detail }}</span> }</span>
            @if (s.option.id === value()) { <app-icon name="check" [size]="14" /> }
          </li>
        }
        @if (more() > 0) { <li class="listbox-note" role="presentation">{{ more() }} more - keep typing to narrow the list.</li> }
      </ul>
    }
    <span class="sr-only" aria-live="polite">{{ announcement() }}</span>`,
})
export class Typeahead implements ControlValueAccessor {
  private static seq = 0;
  protected readonly field = inject(Field, { optional: true });
  private readonly ngControl = inject(NgControl, { self: true, optional: true });
  private readonly cdr = inject(ChangeDetectorRef);
  private readonly ownId = this.field?.id ?? `ta${++Typeahead.seq}`;
  /** Use when the label lives outside an <app-field> (e.g. <label [for]>). */
  readonly inputIdOverride = input<string | undefined>(undefined);
  get inputId(): string { return this.inputIdOverride() ?? this.ownId; }

  /** Local options (client-side filtering). */
  readonly options = input<readonly TypeaheadOption[] | null | undefined>(undefined);
  /** Remote search; used instead of `options` when set. */
  readonly search = input<((q: string) => Observable<readonly TypeaheadOption[]>) | undefined>(undefined);
  readonly minChars = input(0);
  /** Label for a value whose option is not loaded (remote mode). */
  readonly selectedLabel = input<string | undefined>(undefined);
  readonly placeholder = input('Type to search');
  readonly ariaLabel = input<string>('');
  readonly emptyText = input('No matches');
  readonly clearable = input(true);
  readonly disabled = input(false);
  /** Standalone use (without forms). */
  readonly valueInput = input<string | null | undefined>(undefined, { alias: 'value' });
  readonly valueChange = output<string>();
  /** The full chosen option (or null when cleared). */
  readonly selected = output<TypeaheadOption | null>();

  protected readonly value = signal('');
  protected readonly text = signal('');
  protected readonly open = signal(false);
  protected readonly active = signal(-1);
  protected readonly searching = signal(false);
  protected readonly failed = signal(false);
  private readonly formDisabled = signal(false);
  private readonly remote = signal<readonly TypeaheadOption[]>([]);
  private readonly typed = signal(false);
  private readonly box = viewChild<ElementRef<HTMLInputElement>>('box');
  private readonly terms = new Subject<string>();
  private remoteLabel = '';
  private onChange: (v: string) => void = () => undefined;
  private onTouched: () => void = () => undefined;

  protected readonly isDisabled = computed(() => this.disabled() || this.formDisabled());
  protected readonly needMore = computed(() => !!this.search() && this.text().trim().length < this.minChars());

  private readonly matches = computed<Shown[]>(() => {
    const q = this.typed() ? this.text().trim() : '';
    const source = this.search() ? this.remote() : (this.options() ?? []);
    if (!q) return source.map(o => ({ option: o, parts: [{ text: o.label, hit: false }] }));
    const lq = q.toLowerCase();
    const scored: { o: TypeaheadOption; rank: number }[] = [];
    for (const o of source) {
      const label = o.label.toLowerCase();
      const i = label.indexOf(lq);
      const rank = label.startsWith(lq) ? 0 : i > 0 && /[\s._:/@-]/.test(label[i - 1]) ? 1 : i >= 0 ? 2 : (o.detail ?? '').toLowerCase().includes(lq) ? 3 : -1;
      if (rank >= 0 || this.search()) scored.push({ o, rank: rank < 0 ? 4 : rank });
    }
    scored.sort((a, b) => a.rank - b.rank || a.o.label.localeCompare(b.o.label));
    return scored.map(({ o }) => ({ option: o, parts: highlight(o.label, q) }));
  });
  protected readonly shown = computed(() => this.matches().slice(0, MAX_SHOWN));
  protected readonly more = computed(() => this.matches().length - this.shown().length);
  protected readonly announcement = computed(() =>
    this.open() && !this.searching() && !this.needMore() ? `${this.matches().length} suggestion${this.matches().length === 1 ? '' : 's'}` : '');

  constructor() {
    if (this.ngControl) this.ngControl.valueAccessor = this;
    if (this.field && this.ngControl) this.field.control = this.ngControl;

    // Standalone [value] binding.
    effect(() => {
      const v = this.valueInput();
      if (v !== undefined) this.applyValue(v ?? '');
    });
    // Keep the shown label in sync when options arrive after the value.
    effect(() => {
      this.options();
      const label = this.selectedLabel();
      if (label) this.remoteLabel = label;
      if (!this.typed()) this.showText(this.labelFor(this.value()));
    });

    const sub: Subscription = this.terms.pipe(
      debounceTime(200),
      switchMap(q => {
        const fn = this.search();
        if (!fn || q.length < this.minChars()) return of<readonly TypeaheadOption[] | null>([]);
        this.searching.set(true);
        return fn(q).pipe(catchError(() => of(null)));
      }),
    ).subscribe(r => {
      this.searching.set(false);
      this.failed.set(r === null);
      this.remote.set(r ?? []);
      this.active.set(r?.length ? 0 : -1);
    });
    inject(DestroyRef).onDestroy(() => sub.unsubscribe());
  }

  // ---- ControlValueAccessor ----
  writeValue(v: unknown): void { this.applyValue(typeof v === 'string' ? v : ''); this.cdr.markForCheck(); }
  registerOnChange(fn: (v: string) => void): void { this.onChange = fn; }
  registerOnTouched(fn: () => void): void { this.onTouched = fn; }
  setDisabledState(d: boolean): void { this.formDisabled.set(d); }

  /** Moves focus to the input (used by wizards to focus the first invalid control). */
  focus(): void { this.box()?.nativeElement.focus(); }

  private applyValue(v: string): void {
    this.value.set(v);
    this.typed.set(false);
    this.showText(this.labelFor(v));
  }

  /** Sets the shown text; also writes the DOM because the property binding skips values it considers unchanged. */
  private showText(t: string): void {
    this.text.set(t);
    const el = this.box()?.nativeElement;
    if (el && el.value !== t) el.value = t;
  }

  private labelFor(id: string): string {
    if (!id) return '';
    const all = this.search() ? this.remote() : (this.options() ?? []);
    return all.find(o => o.id === id)?.label ?? this.selectedLabel() ?? this.remoteLabel ?? '';
  }

  protected onInput(e: Event): void {
    const v = e.target instanceof HTMLInputElement ? e.target.value : '';
    this.text.set(v);
    this.typed.set(true);
    this.open.set(true);
    this.active.set(v.trim() ? 0 : -1);
    if (this.search()) this.terms.next(v.trim());
  }

  protected onFocus(): void { if (!this.search()) this.openList(); }

  protected openList(): void {
    if (this.isDisabled()) return;
    this.open.set(true);
    const i = this.shown().findIndex(s => s.option.id === this.value());
    this.active.set(i >= 0 ? i : this.shown().length ? 0 : -1);
  }

  protected onBlur(): void {
    this.open.set(false);
    // Free text never becomes the value: revert to the current selection.
    this.typed.set(false);
    this.showText(this.labelFor(this.value()));
    this.onTouched();
  }

  protected onKey(e: KeyboardEvent): void {
    const n = this.shown().length;
    switch (e.key) {
      case 'ArrowDown':
        e.preventDefault();
        if (!this.open()) { this.openList(); return; }
        if (n) this.active.set((this.active() + 1) % n);
        break;
      case 'ArrowUp':
        e.preventDefault();
        if (!this.open()) { this.openList(); return; }
        if (n) this.active.set((this.active() - 1 + n) % n);
        break;
      case 'Home': case 'End':
        if (this.open() && n) { e.preventDefault(); this.active.set(e.key === 'Home' ? 0 : n - 1); }
        break;
      case 'Enter':
        if (this.open() && this.active() >= 0 && this.active() < n) { e.preventDefault(); this.choose(this.shown()[this.active()].option); }
        break;
      case 'Escape':
        if (this.open()) { e.preventDefault(); this.open.set(false); this.typed.set(false); this.showText(this.labelFor(this.value())); }
        else if (this.value() && this.clearable()) { e.preventDefault(); this.clear(); }
        break;
      case 'Tab':
        this.open.set(false);
        break;
    }
  }

  protected choose(o: TypeaheadOption): void {
    if (o.disabled) return;
    this.remoteLabel = o.label;
    this.commit(o.id);
    this.showText(o.label);
    this.typed.set(false);
    this.open.set(false);
    this.selected.emit(o);
  }

  protected clear(): void {
    this.commit('');
    this.showText('');
    this.typed.set(false);
    this.selected.emit(null);
    this.box()?.nativeElement.focus();
  }

  private commit(id: string): void {
    if (id === this.value()) return;
    this.value.set(id);
    this.onChange(id);
    this.onTouched();
    this.valueChange.emit(id);
  }
}

/** Splits `label` into plain and matched segments (rendered as text, never as HTML). */
export function highlight(label: string, q: string): Segment[] {
  if (!q) return [{ text: label, hit: false }];
  const i = label.toLowerCase().indexOf(q.toLowerCase());
  if (i < 0) return [{ text: label, hit: false }];
  return [{ text: label.slice(0, i), hit: false }, { text: label.slice(i, i + q.length), hit: true }, { text: label.slice(i + q.length), hit: false }]
    .filter(s => s.text.length > 0);
}
