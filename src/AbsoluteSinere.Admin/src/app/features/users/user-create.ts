import { ChangeDetectionStrategy, Component, ElementRef, Injector, afterNextRender, inject, signal, viewChild } from '@angular/core';
import { NonNullableFormBuilder, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { ApiService } from '../../core/api.service';
import { toApiError } from '../../core/api-error';
import { FormProblem, FormSection, firstInvalidSection, handleSaveError, opt, sectionForServerErrors, validateSection } from '../../core/forms';
import { PLATFORM_APPLICATION_ID, RoleInfo, USER_TYPE_LABELS, UserCreateMode, UserCreated, UserType } from '../../core/models';
import { SessionService } from '../../core/session.service';
import { ToastService } from '../../core/ui.services';
import { HasUnsavedChanges } from '../../core/unsaved.guard';
import { SHARED } from '../../shared';
import { RolePicker } from '../../shared/pickers';
import { Stepper } from '../../shared/stepper';

const SECTIONS: readonly FormSection[] = [
  { id: 'account', label: 'Account', controls: ['username', 'email', 'displayName', 'givenName', 'familyName', 'userType'] },
  { id: 'signin', label: 'Sign-in setup', controls: ['mode', 'password'] },
  { id: 'roles', label: 'Roles', controls: [], optional: true },
];

@Component({
  selector: 'app-user-create',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [SHARED, Stepper, RolePicker],
  template: `
    @if (created(); as c) {
      <app-page-header title="User created" [description]="c.user.username" />
      @if (c.inviteUrl) {
        <app-secret-reveal [secret]="c.inviteUrl" label="Invite link" title="Send the invite link"
          (done)="openUser(c.user.id)" />
        <p class="small muted mt-2"><span class="msg-code">W5004</span> Anyone with this link can set the password. Send it over a trusted channel. It expires {{ c.inviteExpiresAt | dateTime }} and works once.</p>
      } @else {
        <div class="card"><p>The account is ready.@if (form.controls.mode.value === 'password') { The user must choose a new password at first sign-in. }@if (c.inviteEmailed) { <span class="msg-code">S5019</span> The invite was emailed to the user. It is valid until {{ c.inviteExpiresAt | dateTime }}. }</p>
          <button type="button" class="btn btn-primary" (click)="openUser(c.user.id)">Open user</button></div>
      }
    } @else {
      <app-page-header title="New user" [backLink]="backLink" [backLabel]="backLabel"
        description="Create a local account that signs in with a username and password on this identity provider." />
      @if (!session.canWrite()) {
        <div class="card state-panel"><app-icon name="lock" [size]="32" /><h2><span class="msg-code">E5003</span> Permission denied</h2><p class="muted">Creating users requires the platform.admin role.</p></div>
      } @else {
        <form [formGroup]="form" (ngSubmit)="stepper()?.next()" novalidate aria-label="New user">
          <app-form-errors [problem]="formErrors()" />
          <app-stepper label="Create user steps" [steps]="steps" [(current)]="step" [validate]="validateStep" finishLabel="Create user"
            busyLabel="Creating..." [busy]="saving()" (finished)="save()" (cancelled)="cancel()">
            @switch (steps[step()].id) {
              @case ('account') {
                <div class="form-grid">
                  <app-field label="Username" [required]="true" hint="3-100 characters: letters, digits, . _ @ -. Used to sign in.">
                    <input appControl class="input" formControlName="username" autocomplete="off" spellcheck="false" />
                  </app-field>
                  <app-field label="Email" [optional]="true">
                    <input appControl class="input" type="email" formControlName="email" autocomplete="off" />
                  </app-field>
                  <app-field label="Display name" [optional]="true" hint="Defaults to the username.">
                    <input appControl class="input" formControlName="displayName" autocomplete="off" />
                  </app-field>
                  <app-field label="Given name" [optional]="true"><input appControl class="input" formControlName="givenName" autocomplete="off" /></app-field>
                  <app-field label="Family name" [optional]="true"><input appControl class="input" formControlName="familyName" autocomplete="off" /></app-field>
                </div>
                <fieldset class="plain-fieldset">
                  <legend class="label">User type</legend>
                  <div class="radio-row">
                    <label class="check"><input type="radio" formControlName="userType" value="AppUser" /> App user <span class="small muted">- signs in to applications</span></label>
                    <label class="check"><input type="radio" formControlName="userType" value="IdpUser" /> IdP user <span class="small muted">- may administer this platform</span></label>
                  </div>
                </fieldset>
              }
              @case ('signin') {
                <fieldset class="plain-fieldset">
                  <legend class="label">How will the user get a password?</legend>
                  <div class="stack-sm">
                    <label class="check"><input type="radio" formControlName="mode" value="invite" />
                      <span><strong>Invite</strong> (recommended)<br /><span class="small muted">@if (session.emailEnabled()) { The user gets a one-time link by email (valid 72 hours) and chooses their own password. Without an email address, you get the link to send. } @else { You get a one-time link (valid 72 hours) to send to the user. They choose their own password. }</span></span></label>
                    <label class="check"><input type="radio" formControlName="mode" value="password" />
                      <span><strong>Temporary password</strong><br /><span class="small muted">You set a password now. The user must replace it at first sign-in.</span></span></label>
                    <label class="check"><input type="radio" formControlName="mode" value="none" />
                      <span><strong>Later</strong><br /><span class="small muted">Create the account only. Send an invite from the user page when ready.</span></span></label>
                  </div>
                </fieldset>
                @if (mode() === 'password') {
                  <app-field label="Temporary password" [required]="true" hint="At least 12 characters; must not contain the username or name.">
                    <input appControl class="input mono" type="password" formControlName="password" autocomplete="new-password" />
                  </app-field>
                }
              }
              @case ('roles') {
                <p class="muted">Users inherit every permission of their roles. You can add exceptions per permission on the user page afterwards.</p>
                <div class="mapping-form">
                  <app-role-picker [resetToken]="pickerReset()" [allowPlatform]="form.controls.userType.value === 'IdpUser'" (roleChange)="picked.set($event)" />
                  <button type="button" class="btn" (click)="addRole()" [disabled]="!picked()"><app-icon name="plus" />Add role</button>
                </div>
                <ul class="badge-list mt-3" aria-label="Selected roles">
                  @for (r of roles(); track r.id) {
                    <li class="badge">{{ r.applicationName }} / {{ r.name }}
                      <button type="button" class="btn btn-ghost btn-sm" (click)="removeRole(r.id)"><app-icon name="close" [size]="14" /><span class="sr-only">Remove {{ r.name }}</span></button></li>
                  } @empty { <li class="small muted">No roles selected.</li> }
                </ul>
              }
              @case ('review') {
                @let v = form.getRawValue();
                <div class="review">
                  <section class="review-section" aria-labelledby="urv-a">
                    <div class="review-head"><h3 id="urv-a">Account</h3><button type="button" class="btn btn-sm btn-ghost" (click)="stepper()?.goTo(0)">Edit<span class="sr-only"> account</span></button></div>
                    <dl class="kv"><dt>Username</dt><dd>{{ v.username }}</dd><dt>Email</dt><dd>{{ v.email || '-' }}</dd>
                      <dt>Display name</dt><dd>{{ v.displayName || v.username }}</dd><dt>User type</dt><dd>{{ typeLabels[v.userType] }}</dd></dl>
                  </section>
                  <section class="review-section" aria-labelledby="urv-s">
                    <div class="review-head"><h3 id="urv-s">Sign-in setup</h3><button type="button" class="btn btn-sm btn-ghost" (click)="stepper()?.goTo(1)">Edit<span class="sr-only"> sign-in setup</span></button></div>
                    <dl class="kv"><dt>Password</dt><dd>{{ modeLabel(v.mode) }}</dd></dl>
                  </section>
                  <section class="review-section" aria-labelledby="urv-r">
                    <div class="review-head"><h3 id="urv-r">Roles</h3><button type="button" class="btn btn-sm btn-ghost" (click)="stepper()?.goTo(2)">Edit<span class="sr-only"> roles</span></button></div>
                    <p>@for (r of roles(); track r.id) { <span class="badge">{{ r.applicationName }} / {{ r.name }}</span> } @empty { None }</p>
                  </section>
                </div>
              }
            }
          </app-stepper>
        </form>
      }
    }`,
})
export class UserCreatePage implements HasUnsavedChanges {
  private readonly api = inject(ApiService);
  private readonly router = inject(Router);
  private readonly toast = inject(ToastService);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly fb = inject(NonNullableFormBuilder);
  private readonly injector = inject(Injector);
  protected readonly session = inject(SessionService);
  protected readonly typeLabels = USER_TYPE_LABELS;

  private readonly initialType: UserType = inject(ActivatedRoute).snapshot.queryParamMap.get('type') === 'IdpUser' ? 'IdpUser' : 'AppUser';
  protected readonly backLink = this.initialType === 'IdpUser' ? '/users/idp' : '/users/app';
  protected readonly backLabel = this.initialType === 'IdpUser' ? 'IdP users' : 'App users';

  protected readonly steps: readonly FormSection[] = [...SECTIONS, { id: 'review', label: 'Review', controls: [] }];
  protected readonly step = signal(0);
  protected readonly stepper = viewChild(Stepper);
  protected readonly saving = signal(false);
  protected readonly formErrors = signal<FormProblem | null>(null);
  protected readonly created = signal<UserCreated | null>(null);
  protected readonly mode = signal<UserCreateMode>('invite');
  protected readonly roles = signal<RoleInfo[]>([]);
  protected readonly picked = signal<RoleInfo | null>(null);
  protected readonly pickerReset = signal(0);

  protected readonly form = this.fb.group({
    username: ['', [Validators.required, Validators.pattern(/^[A-Za-z0-9._@-]{3,100}$/)]],
    email: ['', [Validators.email, Validators.maxLength(320)]],
    displayName: ['', Validators.maxLength(200)],
    givenName: ['', Validators.maxLength(200)],
    familyName: ['', Validators.maxLength(200)],
    userType: this.fb.control<UserType>(this.initialType),
    mode: this.fb.control<UserCreateMode>('invite'),
    password: [''],
  });

  protected readonly validateStep = (i: number): boolean => {
    const s = this.steps[i];
    return !s || validateSection(this.form, s, this.host.nativeElement);
  };

  constructor() {
    const c = this.form.controls;
    c.mode.valueChanges.subscribe(m => {
      this.mode.set(m);
      c.password.setValidators(m === 'password' ? [Validators.required, Validators.minLength(12), Validators.maxLength(256)] : []);
      c.password.updateValueAndValidity();
    });
    // Platform roles are only for IdP users: drop them if the type changes.
    c.userType.valueChanges.subscribe(t => {
      if (t !== 'IdpUser') this.roles.update(list => list.filter(r => r.applicationId !== PLATFORM_APPLICATION_ID));
    });
  }

  hasUnsavedChanges(): boolean { return !!this.created()?.inviteUrl || (this.form.dirty && !this.created()); }

  protected modeLabel(m: UserCreateMode): string {
    return m === 'invite' ? 'Invite link (user chooses it)' : m === 'password' ? 'Temporary password (must change at first sign-in)' : 'Set up later';
  }

  protected addRole(): void {
    const r = this.picked();
    if (!r) return;
    this.roles.update(list => list.some(x => x.id === r.id) ? list : [...list, r]);
    this.picked.set(null);
    this.pickerReset.update(n => n + 1);
    this.form.markAsDirty();
  }

  protected removeRole(id: string): void { this.roles.update(list => list.filter(r => r.id !== id)); }

  protected save(): void {
    this.formErrors.set(null);
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      const i = firstInvalidSection(this.form, SECTIONS);
      if (i >= 0) this.stepper()?.goTo(i);
      return;
    }
    const v = this.form.getRawValue();
    this.saving.set(true);
    this.api.users.create({
      username: v.username.trim(), email: opt(v.email), displayName: opt(v.displayName), givenName: opt(v.givenName), familyName: opt(v.familyName),
      userType: v.userType, mode: v.mode, password: v.mode === 'password' ? v.password : undefined, roleIds: this.roles().map(r => r.id),
    }).subscribe({
      next: res => {
        this.saving.set(false);
        this.form.controls.password.reset('');
        this.created.set(res);
        if (res.inviteUrl) this.toast.warning('W5004', 'Copy the invite link now - it is shown only once.');
        else if (res.inviteEmailed) this.toast.success('S5019', 'Invite emailed to the user.');
        else this.toast.success('S5002', `User ${res.user.username} created.`);
      },
      error: (e: unknown) => {
        this.saving.set(false);
        const err = toApiError(e);
        const i = sectionForServerErrors(err, SECTIONS);
        if (i >= 0) this.stepper()?.goTo(i);
        afterNextRender(() => this.formErrors.set(handleSaveError(this.form, err, this.host.nativeElement)), { injector: this.injector });
      },
    });
  }

  protected cancel(): void { void this.router.navigate([this.backLink]); }

  protected openUser(id: string): void {
    this.form.markAsPristine();
    this.created.set(null);
    void this.router.navigate(['/users', id]);
  }
}
