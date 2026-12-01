import { Injectable, signal } from '@angular/core';

/** One object a restore can start from, with the instant to bring it back to. */
export interface RestoreChoice {
  logical_object_id: string;
  object_type: string;
  name: string;
  /** The instant to restore to; null brings a deleted object back as it was just before its deletion. */
  at: string | null;
  /** One line under the title saying where the restore came from. */
  context: string;
  /** Why this object cannot be restored from here, when it cannot. */
  unavailable?: string;
}

export type RestoreRequest =
  /** A new restore of one of these objects (the first is chosen). */
  | { kind: 'restore'; choices: RestoreChoice[] }
  /** Continue a stored plan: authorize it, or follow it while it runs. */
  | { kind: 'resume'; operationId: string }
  /** Plan and run the reversal of what a failed restore applied. */
  | { kind: 'compensate'; operationId: string };

/**
 * Opens the restore dialog from anywhere: a change, an object version, a
 * restore in the log. The dialog is mounted once, in the shell.
 */
@Injectable({ providedIn: 'root' })
export class RestoreDialogService {
  readonly request = signal<RestoreRequest | null>(null);
  /** Bumped when the dialog closes after it stored or ran something, so open lists read again. */
  readonly changed = signal(0);

  open(request: RestoreRequest): void {
    this.request.set(request);
  }

  /** The dialog closed; `changed` when it stored a plan or ran a restore. */
  closed(changed: boolean): void {
    this.request.set(null);
    if (changed) this.changed.update((count) => count + 1);
  }
}
