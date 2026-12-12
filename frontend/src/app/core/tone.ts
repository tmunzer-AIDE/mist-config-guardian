/** The five semantic tones the app uses for states, rules and readings. */
export type Tone = 'crit' | 'warn' | 'ok' | 'none' | 'info';

/**
 * Instrument status kinds. Each has a shape as well as a colour: good square,
 * warn diamond, bad filled circle, run accent circle, off hollow.
 */
export type StatusKind = 'good' | 'warn' | 'bad' | 'run' | 'off';

/** The Instrument status kind each tone shows as. */
export const TONE_PILL: Record<Tone, StatusKind> = {
  ok: 'good',
  warn: 'warn',
  crit: 'bad',
  info: 'run',
  none: 'off',
};
