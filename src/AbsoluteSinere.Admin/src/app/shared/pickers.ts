import { ChangeDetectionStrategy, Component, DestroyRef, computed, effect, inject, input, output, signal } from '@angular/core';
import { Subject, Subscription, debounceTime, distinctUntilChanged, of, switchMap, catchError, map } from 'rxjs';
import { ApiService } from '../core/api.service';
import { applicationLookup, applicationOptions } from '../core/lookups';
import { Typeahead } from './typeahead';
import { loader } from '../core/loader';
import { ApplicationInfo, PrincipalResult, RoleInfo } from '../core/models';
import { Icon } from './icon';

/**
 * Searchable principal combobox (users + service principals) following the WAI-ARIA combobox pattern:
 * arrow keys move, Enter selects, Escape closes.
 */
@Component({
  selector: 'app-principal-picker',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [Icon],
  template: `
    <div class="field combobox">
      <label [attr.for]="inputId">{{ label() }}</label>
      <span class="hint" [id]="inputId + '-hint'">Type at least 2 characters to search users and service principals.</span>
      <input [id]="inputId" class="input" type="search" role="combobox" autocomplete="off" aria-autocomplete="list"
        [attr.aria-expanded]="open()" [attr.aria-controls]="inputId + '-list'" [attr.aria-describedby]="inputId + '-hint'"
        [attr.aria-activedescendant]="active() >= 0 ? inputId + '-opt-' + active() : null"
        [value]="query()" (input)="onInput($event)" (keydown)="onKey($event)" (blur)="onBlur()" />
      @if (open()) {
        <ul class="listbox" role="listbox" [id]="inputId + '-list'" [attr.aria-label]="label() + ' results'">
          @if (searching()) { <li class="listbox-note" role="presentation">Searching...</li> }
          @else if (failed()) { <li class="listbox-note" role="presentation">Search failed. Try again.</li> }
          @else if (!results().length) { <li class="listbox-note" role="presentation">No users or service principals match.</li> }
          @for (r of results(); track r.type + r.id; let i = $index) {
            <li role="option" [id]="inputId + '-opt-' + i" [attr.aria-selected]="i === active()" [class.active]="i === active()"
              (mousedown)="$event.preventDefault(); choose(r)">
              <app-icon [name]="r.type === 'User' ? 'user' : 'apiKey'" [size]="16" />
              <span><strong>{{ r.name }}</strong> <span class="muted small">{{ r.type === 'User' ? 'User' : 'Service principal' }}{{ r.detail ? ' | ' + r.detail : '' }}</span></span>
            </li>
          }
        </ul>
      }
      <span class="sr-only" aria-live="polite">{{ open() && !searching() ? results().length + ' results' : '' }}</span>
    </div>`,
})
export class PrincipalPicker {
  private static seq = 0;
  private readonly api = inject(ApiService);
  readonly inputId = `pp${++PrincipalPicker.seq}`;
  readonly label = input('Principal');
  readonly selected = output<PrincipalResult>();

  protected readonly query = signal('');
  protected readonly results = signal<PrincipalResult[]>([]);
  protected readonly open = signal(false);
  protected readonly searching = signal(false);
  protected readonly failed = signal(false);
  protected readonly active = signal(-1);
  private readonly terms = new Subject<string>();

  constructor() {
    const sub: Subscription = this.terms.pipe(
      debounceTime(250),
      distinctUntilChanged(),
      switchMap(q => {
        if (q.length < 2) return of<PrincipalResult[] | null>([]);
        this.searching.set(true);
        return this.api.searchPrincipals(q).pipe(catchError(() => of(null)));
      }),
    ).subscribe(r => {
      this.searching.set(false);
      this.failed.set(r === null);
      this.results.set(r ?? []);
      this.active.set(r && r.length ? 0 : -1);
    });
    inject(DestroyRef).onDestroy(() => sub.unsubscribe());
  }

  protected onInput(e: Event): void {
    const v = e.target instanceof HTMLInputElement ? e.target.value : '';
    this.query.set(v);
    this.open.set(v.trim().length >= 2);
    this.terms.next(v.trim());
  }

  protected onKey(e: KeyboardEvent): void {
    const n = this.results().length;
    if (e.key === 'ArrowDown') { e.preventDefault(); if (!this.open() && this.query().length >= 2) this.open.set(true); else if (n) this.active.set((this.active() + 1) % n); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); if (n) this.active.set((this.active() - 1 + n) % n); }
    else if (e.key === 'Enter') { if (this.open() && this.active() >= 0 && this.active() < n) { e.preventDefault(); this.choose(this.results()[this.active()]); } }
    else if (e.key === 'Escape') { if (this.open()) { e.preventDefault(); this.open.set(false); } }
  }

  protected onBlur(): void { this.open.set(false); }

  protected choose(r: PrincipalResult): void {
    this.selected.emit(r);
    this.query.set('');
    this.results.set([]);
    this.open.set(false);
    this.active.set(-1);
  }
}

/** Application -> role selector (two typeaheads). Emits the chosen role (or null). */
@Component({
  selector: 'app-role-picker',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [Typeahead],
  template: `
    <div class="form-grid">
      <div class="field">
        <label [attr.for]="uid + '-app'">Application</label>
        <app-typeahead [inputIdOverride]="uid + '-app'" placeholder="Search applications" [options]="appOptions()" [value]="appId()"
          emptyText="No applications match" (valueChange)="selectApp($event)" />
        @if (appsLoader.state() === 'error') { <span class="error-text">Applications could not be loaded.</span> }
      </div>
      <div class="field">
        <label [attr.for]="uid + '-role'">Role</label>
        <app-typeahead [inputIdOverride]="uid + '-role'" [placeholder]="rolesLoading() ? 'Loading roles...' : (appId() ? 'Search roles' : 'Choose an application first')"
          [options]="roleOptions()" [value]="roleId()" [disabled]="!appId()" [emptyText]="rolesLoading() ? 'Loading roles...' : 'No roles match'" (valueChange)="selectRole($event)" />
        @if (appId() && !rolesLoading() && !activeRoles().length) { <span class="hint">This application has no active roles.</span> }
      </div>
    </div>`,
})
export class RolePicker {
  private static seq = 0;
  private readonly api = inject(ApiService);
  readonly uid = `rp${++RolePicker.seq}`;
  readonly roleChange = output<RoleInfo | null>();
  /** Reset trigger: increment to clear the selection after a successful add. */
  readonly resetToken = input(0);
  /** When false, applications of kind Platform (platform.admin / platform.auditor roles) are not offered. */
  readonly allowPlatform = input(true);

  protected readonly appsLoader = applicationLookup(true);
  protected readonly appOptions = computed(() => applicationOptions(this.appsLoader.value(), { allowPlatform: this.allowPlatform() }));
  protected readonly appId = signal('');
  protected readonly roleId = signal('');
  protected readonly roles = signal<RoleInfo[]>([]);
  protected readonly rolesLoading = signal(false);
  protected readonly activeRoles = computed(() => this.roles().filter(r => r.status === 'Active'));
  protected readonly roleOptions = computed(() => this.activeRoles().map(r => ({
    id: r.id, label: r.name, detail: [r.description, r.permissions.length + ' permission' + (r.permissions.length === 1 ? '' : 's')].filter(Boolean).join(' | '),
  })));
  private rolesSub?: Subscription;

  constructor() {
    effect(() => {
      this.resetToken();
      this.roleId.set('');
    });
    inject(DestroyRef).onDestroy(() => this.rolesSub?.unsubscribe());
  }

  protected selectApp(id: string): void {
    this.appId.set(id);
    this.roleId.set('');
    this.roles.set([]);
    this.roleChange.emit(null);
    this.rolesSub?.unsubscribe();
    if (!id) return;
    this.rolesLoading.set(true);
    this.rolesSub = this.api.roles.list(id).subscribe({
      next: r => { this.roles.set(r); this.rolesLoading.set(false); },
      error: () => { this.roles.set([]); this.rolesLoading.set(false); },
    });
  }

  protected selectRole(id: string): void {
    this.roleId.set(id);
    this.roleChange.emit(this.roles().find(r => r.id === id) ?? null);
  }
}
