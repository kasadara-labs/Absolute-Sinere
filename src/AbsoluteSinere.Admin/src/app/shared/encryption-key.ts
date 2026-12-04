import { ChangeDetectionStrategy, Component, DestroyRef, inject, input, signal } from '@angular/core';
import { FormControl, ReactiveFormsModule } from '@angular/forms';
import { EncryptionKeyInfo } from '../core/models';
import { Icon } from './icon';
import { CopyField, Field, FieldControl } from './ui';

const MAX_KEY_FILE_BYTES = 64 * 1024;

function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/**
 * Token encryption (JWE) section: an on/off toggle, the stored key summary and a key input that accepts pasted
 * JWK / PEM text or a file read locally in the browser (binary DER certificates are converted to base64).
 * The parent owns the controls so server field errors (e.g. idTokenEncryptionKey) map onto them directly.
 */
@Component({
  selector: 'app-encryption-key',
  // Reads plain FormControl values (not signals), so it must be checked with its parent.
  changeDetection: ChangeDetectionStrategy.Eager,
  imports: [ReactiveFormsModule, Icon, Field, FieldControl, CopyField],
  template: `
    <div class="enc-box">
      <label class="check"><input type="checkbox" [formControl]="enabled()" />
        <span><strong>{{ toggleLabel() }}</strong><br /><span class="small muted">{{ toggleHint() }}</span></span></label>
      @if (enabled().value) {
        <p class="small">Algorithms: key management <code>{{ keyManagement() }}</code>, content encryption <code>{{ contentEncryption() }}</code>.
          Keys must be RSA, 2048 bits or more.</p>
        @for (n of notes(); track $index) { <div class="alert alert-info"><app-icon name="info" /><span>{{ n }}</span></div> }
        @if (keyInfo(); as k) {
          <dl class="kv">
            <dt>Stored key</dt><dd>{{ k.kty }} {{ k.keySize }} bits</dd>
            <dt>Key ID (kid)</dt><dd>@if (k.kid) { <app-copy-field [value]="k.kid" label="key ID" /> } @else { <span class="muted">none</span> }</dd>
            <dt>Thumbprint</dt><dd><app-copy-field [value]="k.thumbprint" label="key thumbprint" /></dd>
          </dl>
        }
        <app-field [label]="keyInfo() ? 'Replace public key' : 'Public key'" [required]="!keyInfo()" [optional]="!!keyInfo()"
          [hint]="keyInfo() ? 'Leave empty to keep the stored key. ' + formatHint : formatHint">
          <textarea appControl class="textarea" rows="6" spellcheck="false" [formControl]="key()"
            placeholder='{"kty":"RSA","n":"...","e":"AQAB"} or -----BEGIN PUBLIC KEY-----'></textarea>
        </app-field>
        <div class="field">
          <label [attr.for]="fileId">Or load the key from a file</label>
          <input [id]="fileId" type="file" class="input" accept=".pem,.crt,.cer,.der,.json,.jwk,.txt,.key,.pub"
            [attr.aria-describedby]="fileId + '-hint'" (change)="onFile($event)" [disabled]="key().disabled" />
          <span class="hint" [id]="fileId + '-hint'">Read in your browser only. Nothing is uploaded until you save.</span>
          @if (fileError(); as e) { <span class="error-text" role="alert"><app-icon name="alert" [size]="14" /> {{ e }}</span> }
        </div>
      }
    </div>`,
})
export class EncryptionKeyInput {
  private static seq = 0;
  readonly fileId = `enc-file-${++EncryptionKeyInput.seq}`;
  protected readonly formatHint = 'Paste a JWK (JSON), a PEM public key or a PEM/base64 X.509 certificate. Never paste a private key.';

  readonly enabled = input.required<FormControl<boolean>>();
  readonly key = input.required<FormControl<string>>();
  readonly keyInfo = input<EncryptionKeyInfo | undefined>();
  readonly toggleLabel = input.required<string>();
  readonly toggleHint = input('');
  readonly notes = input<readonly string[]>([]);
  readonly keyManagement = input<string | undefined, string | undefined>('RSA-OAEP', { transform: (v: string | undefined) => v ?? 'RSA-OAEP' });
  readonly contentEncryption = input<string | undefined, string | undefined>('A256CBC-HS512', { transform: (v: string | undefined) => v ?? 'A256CBC-HS512' });
  protected readonly fileError = signal<string | null>(null);
  private destroyed = false;

  constructor() { inject(DestroyRef).onDestroy(() => (this.destroyed = true)); }

  protected async onFile(e: Event): Promise<void> {
    this.fileError.set(null);
    const input = e.target instanceof HTMLInputElement ? e.target : null;
    const file = input?.files?.[0];
    if (!file) return;
    if (file.size > MAX_KEY_FILE_BYTES) { this.fileError.set('The file is too large to be a public key or certificate.'); return; }
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (this.destroyed) return;
      // DER-encoded certificates start with an ASN.1 SEQUENCE (0x30); everything else is treated as text.
      const isDer = bytes.length > 2 && bytes[0] === 0x30 && (bytes[1] & 0x80) !== 0;
      const text = isDer ? toBase64(bytes) : new TextDecoder().decode(bytes);
      this.key().setValue(text.trim());
      this.key().markAsDirty();
      this.key().markAsTouched();
    } catch {
      this.fileError.set('The file could not be read.');
    } finally {
      if (input) input.value = '';
    }
  }
}
