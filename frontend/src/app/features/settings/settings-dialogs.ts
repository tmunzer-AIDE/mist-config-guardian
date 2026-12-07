/** What the settings tabs ask the page's dialogs to show. */

/** A destructive action awaiting confirmation in the shared dialog. */
export interface ConfirmRequest {
  title: string;
  body: string;
  detail?: string;
  confirmLabel: string;
  danger: boolean;
  run: () => Promise<void>;
}

/** A value the API returns exactly once and will never show again. */
export interface SecretReveal {
  title: string;
  body: string;
  value: string;
  endpoint?: string;
  /** What to say about the value being shown once, in place of the webhook-secret wording. */
  note?: string;
}

/** The cron expression behind a schedule preset. */
export interface CronReveal {
  name: string;
  preset: string;
  expression: string;
  nextRun: string;
}

/**
 * Copy through the async Clipboard API.
 *
 * There is no `document.execCommand` fallback on purpose: it needs the value
 * in a DOM node, and these values are webhook secrets.
 */
export async function copyToClipboard(value: string, label: string): Promise<string> {
  if (!navigator.clipboard?.writeText) {
    return `${label} could not be copied — this browser blocks clipboard access. Select the value and copy it manually.`;
  }
  try {
    await navigator.clipboard.writeText(value);
    return `${label} copied.`;
  } catch {
    return `${label} could not be copied — the browser denied clipboard permission. Select the value and copy it manually.`;
  }
}
