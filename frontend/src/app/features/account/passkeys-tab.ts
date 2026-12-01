import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';

import { ClockService } from '../../core/clock.service';
import { formatDate } from '../../core/format';
import { ceremonyDismissed } from '../../core/webauthn';
import { Passkey } from './account.model';
import {
  AccountService,
  detailOf,
  toCreationOptions,
  toRegisteredCredential,
  webauthnAvailable,
} from './account.service';

@Component({
  selector: 'app-passkeys-tab',
  imports: [],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './passkeys-tab.html',
  styleUrl: './passkeys-tab.scss',
})
export class PasskeysTab {
  private readonly account = inject(AccountService);
  private readonly time = inject(ClockService);

  /** Resolved once: whether this browser can run a registration ceremony. */
  protected readonly supported = signal(webauthnAvailable());

  protected readonly adding = signal(false);
  protected readonly error = signal('');
  protected readonly notice = signal('');
  protected readonly busyId = signal('');
  /** The password that guards a change lives in component state and nowhere else. */
  private readonly password = signal('');
  protected readonly passwordValue = this.password.asReadonly();

  private readonly renamingId = signal('');
  private readonly draftName = signal('');

  protected readonly renaming = this.renamingId.asReadonly();
  protected readonly draft = this.draftName.asReadonly();

  protected readonly credentials = computed(() =>
    this.account.passkeys().map((passkey) => this.toRow(passkey)),
  );

  protected readonly empty = computed(() => this.account.passkeys().length === 0);

  // -------------------------------------------------------------- add flow

  protected setPassword(event: Event): void {
    this.password.set((event.target as HTMLInputElement).value);
  }

  /** Take the password for one request; it is spent whether or not that request succeeds. */
  private spendPassword(): string | null {
    const password = this.password();
    if (!password) {
      this.error.set(
        'Enter your current password first: adding or removing a passkey re-checks it.',
      );
      return null;
    }
    this.password.set('');
    return password;
  }

  protected async add(): Promise<void> {
    if (!this.supported() || this.adding()) {
      return;
    }
    const password = this.spendPassword();
    if (password === null) {
      return;
    }
    this.adding.set(true);
    this.error.set('');
    this.notice.set('');
    try {
      const { challenge_token, options } = await this.account.registrationOptions(password);
      const created = await navigator.credentials.create({
        publicKey: toCreationOptions(options),
      });
      if (created === null) {
        this.notice.set('No passkey was added: your device did not return a credential.');
        return;
      }
      const credential = created as PublicKeyCredential;
      const registered = toRegisteredCredential(credential);
      const passkey = await this.account.registerPasskey(
        challenge_token,
        registered,
        defaultName(credential),
      );
      this.notice.set(`Added ${passkey.name}. You can rename it below.`);
    } catch (cause) {
      if (ceremonyDismissed(cause)) {
        this.notice.set(
          'No passkey was added. The request was dismissed on your device, or the device was already registered.',
        );
      } else {
        this.error.set(detailOf(cause));
      }
    } finally {
      this.adding.set(false);
    }
  }

  // ---------------------------------------------------------------- rename

  protected startRename(passkey: { id: string; name: string }): void {
    this.renamingId.set(passkey.id);
    this.draftName.set(passkey.name);
    this.error.set('');
  }

  protected setDraft(event: Event): void {
    this.draftName.set((event.target as HTMLInputElement).value);
  }

  protected cancelRename(): void {
    this.renamingId.set('');
    this.draftName.set('');
  }

  protected async saveRename(id: string): Promise<void> {
    const name = this.draftName().trim();
    if (!name || this.busyId()) {
      return;
    }
    this.busyId.set(id);
    this.error.set('');
    try {
      await this.account.renamePasskey(id, name);
      this.cancelRename();
      this.notice.set('Passkey renamed.');
    } catch (cause) {
      this.error.set(detailOf(cause));
    } finally {
      this.busyId.set('');
    }
  }

  // ---------------------------------------------------------------- remove

  protected async remove(id: string, name: string): Promise<void> {
    if (this.busyId()) {
      return;
    }
    const password = this.spendPassword();
    if (password === null) {
      return;
    }
    this.busyId.set(id);
    this.error.set('');
    try {
      await this.account.removePasskey(id, password);
      this.notice.set(`Removed ${name}.`);
    } catch (cause) {
      this.error.set(detailOf(cause));
    } finally {
      this.busyId.set('');
    }
  }

  private toRow(passkey: Passkey) {
    const clock = this.account.clock();
    return {
      id: passkey.id,
      name: passkey.name,
      platform: passkey.device_kind === 'platform',
      kind: passkey.device_kind === 'platform' ? 'This device' : 'Security key',
      meta: `Added ${formatDate(new Date(passkey.created_at), clock)} · last used ${
        passkey.last_used_at ? this.time.when(passkey.last_used_at) : 'never'
      }`,
    };
  }
}

/**
 * A first name for a freshly registered credential.
 *
 * The server defaults to a bare "Passkey"; naming by attachment gives the
 * operator something to recognise in the list before they rename it.
 */
function defaultName(credential: PublicKeyCredential): string {
  return credential.authenticatorAttachment === 'cross-platform' ? 'Security key' : 'This device';
}
