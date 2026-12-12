import { LiveService } from './live.service';

describe('Instrument live subscriptions', () => {
  afterEach(() => {
    vi.useRealTimers();
    delete window.Live;
  });

  it('discards a late fallback read and stops receiving after unsubscribe', async () => {
    vi.useFakeTimers();
    let push!: (value: string) => void;
    const unsubscribe = vi.fn();
    window.Live = {
      connect: vi.fn(),
      close: vi.fn(),
      sub: <T>(_topic: string, _params: Record<string, string>, receive: (value: T) => void) => {
        push = (value) => receive(value as T);
        return unsubscribe;
      },
    };
    const receive = vi.fn();
    let resolve!: (value: string) => void;
    const read = vi.fn(() => new Promise<string>((done) => { resolve = done; }));
    const stop = new LiveService().watch('restore', { org: 'one', id: 'a' }, receive, read, 2000);
    await vi.advanceTimersByTimeAsync(2000);
    push('running');
    resolve('queued');
    await vi.advanceTimersByTimeAsync(6000);
    expect(receive.mock.calls).toEqual([['running']]);
    expect(read).toHaveBeenCalledTimes(1);
    document.dispatchEvent(new CustomEvent('live:state', { detail: 'connecting' }));
    await vi.advanceTimersByTimeAsync(2000);
    expect(read).toHaveBeenCalledTimes(2);
    stop();
    resolve('stale');
    push('late');
    await vi.advanceTimersByTimeAsync(2000);
    expect(receive).toHaveBeenCalledTimes(1);
    expect(unsubscribe).toHaveBeenCalledTimes(1);
  });
});
