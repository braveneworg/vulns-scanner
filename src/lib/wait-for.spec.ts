import { waitFor } from './wait-for';

describe('waitFor', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('resolves once the time has passed, and not before', async () => {
    const settled = vi.fn();

    void waitFor(1000).then(settled);
    await vi.advanceTimersByTimeAsync(999);
    const settledEarly = settled.mock.calls.length;

    await vi.advanceTimersByTimeAsync(1);

    expect([settledEarly, settled.mock.calls.length]).toEqual([0, 1]);
  });
});
