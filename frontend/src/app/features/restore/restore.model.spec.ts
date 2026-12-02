import { isRestoreInFlight } from './restore.model';

describe('a superseded plan', () => {
  it('is not in flight, so it is never reopened for review', () => {
    expect(isRestoreInFlight('superseded')).toBe(false);
  });
});
