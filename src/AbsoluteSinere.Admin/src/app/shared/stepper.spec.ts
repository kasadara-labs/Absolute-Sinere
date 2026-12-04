import { Component, signal, viewChild } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { StepDef, Stepper } from './stepper';

@Component({
  imports: [Stepper],
  template: `
    <app-stepper label="Test steps" [steps]="steps" [(current)]="current" [validate]="validate" finishLabel="Create thing"
      (finished)="finished = finished + 1" (cancelled)="cancelled = cancelled + 1">
      <p class="content">Content for {{ steps[current()].id }}</p>
    </app-stepper>`,
})
class Host {
  readonly steps: StepDef[] = [{ id: 'one', label: 'Name' }, { id: 'two', label: 'Details' }, { id: 'review', label: 'Review' }];
  readonly current = signal(0);
  readonly valid = signal(true);
  readonly validated: number[] = [];
  readonly validate = (i: number): boolean => { this.validated.push(i); return this.valid(); };
  finished = 0;
  cancelled = 0;
  readonly stepper = viewChild.required(Stepper);
}

describe('Stepper', () => {
  async function setup() {
    const fixture = TestBed.createComponent(Host);
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    const button = (text: string) => Array.from(el.querySelectorAll<HTMLButtonElement>('.stepper-actions button')).find(b => b.textContent?.trim().startsWith(text));
    const items = () => Array.from(el.querySelectorAll<HTMLLIElement>('.step-item'));
    return { fixture, el, host: fixture.componentInstance, button, items };
  }

  it('renders an ordered list with aria-current="step" and text states (not colour only)', async () => {
    const { el, items } = await setup();
    expect(el.querySelector('ol.step-list')?.getAttribute('aria-label')).toBe('Test steps');
    expect(items()[0].getAttribute('aria-current')).toBe('step');
    expect(items()[0].textContent).toContain('Current step');
    expect(items()[1].textContent).toContain('Not started');
    expect(items()[1].getAttribute('aria-current')).toBeNull();
    expect(el.querySelector('.step-compact')?.textContent?.trim()).toBe('Step 1 of 3: Name');
    expect(el.querySelector('h2.stepper-heading')?.textContent).toContain('Name');
  });

  it('does not advance when the step fails validation', async () => {
    const { fixture, host, button } = await setup();
    host.valid.set(false);
    button('Next')?.click();
    await fixture.whenStable();
    expect(host.validated).toEqual([0]);
    expect(host.current()).toBe(0);
  });

  it('advances on Next, marks earlier steps completed and focuses the new step heading', async () => {
    const { fixture, el, host, button, items } = await setup();
    button('Next')?.click();
    await fixture.whenStable();
    expect(host.current()).toBe(1);
    expect(items()[0].textContent).toContain('Completed');
    expect(items()[1].getAttribute('aria-current')).toBe('step');
    expect(el.querySelector('.content')?.textContent).toContain('two');
    expect(document.activeElement).toBe(el.querySelector('h2.stepper-heading'));
    expect(button('Back')).toBeDefined();
  });

  it('lets users jump back to a completed step, but never forwards past validation', async () => {
    const { fixture, el, host, button } = await setup();
    button('Next')?.click();
    await fixture.whenStable();
    el.querySelector<HTMLButtonElement>('.step-item button.step-link')?.click();
    await fixture.whenStable();
    expect(host.current()).toBe(0);
    host.stepper().goTo(2);
    expect(host.current()).toBe(0);
  });

  it('shows the finish label on the last step and emits finished after validation', async () => {
    const { fixture, host, button } = await setup();
    host.current.set(2);
    await fixture.whenStable();
    expect(button('Next')).toBeUndefined();
    button('Create thing')?.click();
    expect(host.finished).toBe(1);
    host.valid.set(false);
    button('Create thing')?.click();
    expect(host.finished).toBe(1);
  });

  it('emits cancelled and supports Back', async () => {
    const { fixture, host, button } = await setup();
    host.current.set(1);
    await fixture.whenStable();
    button('Back')?.click();
    await fixture.whenStable();
    expect(host.current()).toBe(0);
    button('Cancel')?.click();
    expect(host.cancelled).toBe(1);
  });
});
