import { Injectable, signal } from '@angular/core';

import { ChangeGroupDetail } from '../../core/change-group.model';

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

/**
 * Revert a change: each object it touched, as it was just before the change.
 * The instant is one millisecond before the change, so the version it replaced
 * is the one restored. An object the change created cannot be reverted here.
 */
export function revertChoices(
  change: Pick<ChangeGroupDetail, 'occurred_at' | 'actor' | 'changed_objects'>,
  when: (value: string) => string,
): RestoreChoice[] {
  const before = new Date(Date.parse(change.occurred_at) - 1).toISOString();
  const by = change.actor ? ` by ${change.actor}` : '';
  return change.changed_objects.map((object) => {
    const deleted = object.event === 'delete' || object.event === 'deleted';
    return {
      logical_object_id: object.logical_object_id,
      object_type: object.object_type,
      name: object.object_name,
      at: before,
      context: `${deleted ? 'Deleted' : 'Changed'} ${when(change.occurred_at)}${by}. Restores it as it was just before.`,
      unavailable: object.before_version_id
        ? undefined
        : 'This change created it, and a restore does not delete objects. Delete it in Mist if it should go.',
    };
  });
}
