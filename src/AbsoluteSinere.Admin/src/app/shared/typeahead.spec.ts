import { Component, signal, viewChild } from '@angular/core';
import { FormControl, ReactiveFormsModule } from '@angular/forms';
import { TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { Typeahead, TypeaheadOption, highlight } from './typeahead';
import { Field } from './ui';

const OPTIONS: TypeaheadOption[] = [
  { id: 'a1', label: 'Orders Portal', detail: 'OIDC app' },
  { id: 'a2', label: 'Billing API', detail: 'API' },
  { id: 'a3', label: 'Expense Tracker', detail: 'SAML app | orders' },
  { id: 'a4', label: 'Portal Admin', detail: 'OIDC app' },
];

@Component({
  imports: [Typeahead, Field, ReactiveFormsModule],
  template: `
    <app-field label="Application" [required]="true" hint="Pick one">
      <app-typeahead [formControl]="ctrl" [options]="options()" />
    </app-field>`,
})
class FormHost {
  readonly ctrl = new FormControl('', { nonNullable: true });
  readonly options = signal<TypeaheadOption[]>(OPTIONS);
  readonly ta = viewChild.required(Typeahead);
}

@Component({
  imports: [Typeahead],
  template: `<app-typeahead ariaLabel="User" [search]="search" [minChars]="2" [value]="value()" (valueChange)="value.set($event)" />`,
})
class RemoteHost {
  readonly value = signal('');
  readonly queries: string[] = [];
  readonly search = (q: string) => { this.queries.push(q); return of([{ id: 'u1', label: 'Jane Doe', detail: 'jdoe' }]); };
}

function type(input: HTMLInputElement, text: string): void {
  input.value = text;
  input.dispatchEvent(new Event('input'));
}
function key(input: HTMLInputElement, k: string): void { input.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true })); }

describe('Typeahead', () => {
  async function setup() {
    const fixture = TestBed.createComponent(FormHost);
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    const input = el.querySelector<HTMLInputElement>('input[role="combobox"]')!;
    const options = () => Array.from(el.querySelectorAll<HTMLLIElement>('li[role="option"]'));
    return { fixture, el, input, options, host: fixture.componentInstance };
  }

  it('wires the field label, hint and combobox ARIA attributes', async () => {
    const { el, input } = await setup();
    const label = el.querySelector('label')!;
    expect(label.getAttribute('for')).toBe(input.id);
    expect(input.getAttribute('aria-expanded')).toBe('false');
    expect(input.getAttribute('aria-autocomplete')).toBe('list');
    expect(input.getAttribute('aria-describedby')).toContain('-hint');
  });

  it('filters with prefix matches first and highlights the match', async () => {
    const { fixture, input, options } = await setup();
    type(input, 'port');
    await fixture.whenStable();
    expect(input.getAttribute('aria-expanded')).toBe('true');
    expect(options().map(o => o.querySelector('.typeahead-label')?.textContent?.trim())).toEqual(['Portal Admin', 'Orders Portal']);
    expect(options()[0].querySelector('.hit')?.textContent).toBe('Port');
  });

  it('matches the detail line too', async () => {
    const { fixture, input, options } = await setup();
    type(input, 'saml');
    await fixture.whenStable();
    expect(options().length).toBe(1);
    expect(options()[0].textContent).toContain('Expense Tracker');
  });

  it('selects with the keyboard and updates the form control', async () => {
    const { fixture, input, host } = await setup();
    type(input, 'bill');
    await fixture.whenStable();
    key(input, 'Enter');
    await fixture.whenStable();
    expect(host.ctrl.value).toBe('a2');
    expect(input.value).toBe('Billing API');
    expect(input.getAttribute('aria-expanded')).toBe('false');
  });

  it('moves the active option with arrow keys and exposes aria-activedescendant', async () => {
    const { fixture, input, options } = await setup();
    input.dispatchEvent(new Event('focus'));
    await fixture.whenStable();
    key(input, 'ArrowDown');
    await fixture.whenStable();
    expect(input.getAttribute('aria-activedescendant')).toBe(options()[1].id);
    key(input, 'ArrowUp');
    key(input, 'ArrowUp');
    await fixture.whenStable();
    expect(input.getAttribute('aria-activedescendant')).toBe(options()[options().length - 1].id);
  });

  it('never keeps free text: blur reverts to the selected label', async () => {
    const { fixture, input, host } = await setup();
    host.ctrl.setValue('a1');
    await fixture.whenStable();
    expect(input.value).toBe('Orders Portal');
    type(input, 'something else');
    input.dispatchEvent(new Event('blur'));
    await fixture.whenStable();
    expect(input.value).toBe('Orders Portal');
    expect(host.ctrl.value).toBe('a1');
  });

  it('clears with the clear button and Escape', async () => {
    const { fixture, el, input, host } = await setup();
    host.ctrl.setValue('a3');
    await fixture.whenStable();
    el.querySelector<HTMLButtonElement>('.typeahead-clear')!.click();
    await fixture.whenStable();
    expect(host.ctrl.value).toBe('');
    host.ctrl.setValue('a3');
    await fixture.whenStable();
    key(input, 'Escape'); // first Escape closes the list if open, the next clears
    await fixture.whenStable();
    key(input, 'Escape');
    await fixture.whenStable();
    expect(host.ctrl.value).toBe('');
  });

  it('shows the label once options arrive after the value', async () => {
    const { fixture, input, host } = await setup();
    host.options.set([]);
    host.ctrl.setValue('a4');
    await fixture.whenStable();
    expect(input.value).toBe('');
    host.options.set(OPTIONS);
    await fixture.whenStable();
    expect(input.value).toBe('Portal Admin');
  });

  it('follows the form control disabled state', async () => {
    const { fixture, input, host } = await setup();
    host.ctrl.disable();
    await fixture.whenStable();
    expect(input.disabled).toBe(true);
  });

  it('remote mode waits for minChars, then searches (debounced)', async () => {
    const wait = (ms: number) => new Promise(r => setTimeout(r, ms));
    const fixture = TestBed.createComponent(RemoteHost);
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    const input = el.querySelector<HTMLInputElement>('input[role="combobox"]')!;
    type(input, 'j');
    await wait(260);
    await fixture.whenStable();
    expect(fixture.componentInstance.queries).toEqual([]);
    expect(el.textContent).toContain('Type at least 2 characters');
    type(input, 'ja');
    await wait(260);
    await fixture.whenStable();
    expect(fixture.componentInstance.queries).toEqual(['ja']);
    key(input, 'Enter');
    await fixture.whenStable();
    expect(fixture.componentInstance.value()).toBe('u1');
    expect(input.value).toBe('Jane Doe');
  });

  it('highlight() splits text without HTML', () => {
    expect(highlight('Orders <b>', 'ders')).toEqual([{ text: 'Or', hit: false }, { text: 'ders', hit: true }, { text: ' <b>', hit: false }]);
    expect(highlight('abc', 'x')).toEqual([{ text: 'abc', hit: false }]);
  });
});
