/** The five semantic tones the design uses for badges, rules, and metrics. */
export type Tone = 'crit' | 'warn' | 'ok' | 'none' | 'info';

/** The Homelab pill class that shows each tone. */
export const TONE_PILL: Record<Tone, string> = {
  ok: 'p-good',
  warn: 'p-amber',
  crit: 'p-red',
  info: 'p-blue',
  none: 'p-unknown',
};
