import { ComponentFixture, TestBed } from '@angular/core/testing';
import { SecretReveal, StatusBadge } from './ui';

describe('StatusBadge', () => {
  async function render(value: string, tone?: 'error'): Promise<HTMLElement> {
    const fixture = TestBed.createComponent(StatusBadge);
    fixture.componentRef.setInput('value', value);
    if (tone) fixture.componentRef.setInput('tone', tone);
    await fixture.whenStable();
    return fixture.nativeElement as HTMLElement;
  }

  it.each([
    ['Active', 'badge-success'], ['Revoked', 'badge-error'], ['Retiring', 'badge-warning'], ['Pending', 'badge-info'], ['Disabled', 'badge-neutral'], ['whatever', 'badge-neutral'],
  ])('%s renders text and %s', async (value, cls) => {
    const el = await render(value);
    const badge = el.querySelector('span.badge');
    expect(badge?.classList).toContain(cls);
    expect(badge?.textContent?.trim()).toBe(value);
    // Icon is decorative; status is conveyed by text, not colour alone.
    expect(el.querySelector('app-icon')?.getAttribute('aria-hidden')).toBe('true');
  });

  it('allows an explicit tone override', async () => {
    const el = await render('Active', 'error');
    expect(el.querySelector('span.badge')?.classList).toContain('badge-error');
  });
});

describe('SecretReveal', () => {
  let fixture: ComponentFixture<SecretReveal>;
  let el: HTMLElement;

  beforeEach(async () => {
    fixture = TestBed.createComponent(SecretReveal);
    fixture.componentRef.setInput('secret', 's3cr3t-value');
    fixture.componentRef.setInput('label', 'Client secret');
    await fixture.whenStable();
    el = fixture.nativeElement as HTMLElement;
  });

  it('shows the secret once with a copy affordance and a one-time warning', () => {
    expect(el.querySelector('.secret-reveal')?.textContent).toContain('s3cr3t-value');
    expect(el.querySelector('[role="alert"]')?.textContent).toContain('will not be shown again');
    expect(el.querySelector('app-copy-button button')?.getAttribute('aria-label')).toBe('Copy Client secret');
  });

  it('requires explicit acknowledgment before Done is enabled', async () => {
    const done = vi.fn();
    fixture.componentInstance.done.subscribe(done);
    const button = Array.from(el.querySelectorAll('button')).find(b => b.textContent?.includes('Done'));
    expect(button?.disabled).toBe(true);

    el.querySelector<HTMLInputElement>('input[type="checkbox"]')?.click();
    await fixture.whenStable();
    expect(button?.disabled).toBe(false);
    button?.click();
    expect(done).toHaveBeenCalledTimes(1);
  });

  it('never writes the secret to web storage', () => {
    const all = JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage });
    expect(all).not.toContain('s3cr3t-value');
  });
});
