import { jest } from '@jest/globals';
import { createAlertGate, levelMeetsThreshold, ALERT_MIN_GAP_MS, ALERT_REPEAT_MS } from '../../src/shared/alertPolicy.js';
import { playAlertTone, TONES } from '../../src/shared/alertTone.js';

const ON = { soundEnabled: true, soundLevel: 'high' };

describe('levelMeetsThreshold', () => {
  test('high threshold accepts high and critical only', () => {
    expect(levelMeetsThreshold('critical', 'high')).toBe(true);
    expect(levelMeetsThreshold('high', 'high')).toBe(true);
    expect(levelMeetsThreshold('suspicious', 'high')).toBe(false);
    expect(levelMeetsThreshold('safe', 'high')).toBe(false);
  });
  test('critical threshold', () => {
    expect(levelMeetsThreshold('high', 'critical')).toBe(false);
    expect(levelMeetsThreshold('critical', 'critical')).toBe(true);
  });
  test('safe never alerts, even with a bogus threshold', () => {
    expect(levelMeetsThreshold('safe', 'safe')).toBe(false);
    expect(levelMeetsThreshold('nonsense', 'high')).toBe(false);
  });
});

describe('createAlertGate', () => {
  test('respects the on/off switch', () => {
    const gate = createAlertGate();
    expect(gate({ level: 'critical', key: 'a' }, { ...ON, soundEnabled: false }, 0)).toBe(false);
    expect(gate({ level: 'critical', key: 'a' }, undefined, 0)).toBe(false);
    expect(gate({ level: 'critical', key: 'a' }, ON, 0)).toBe(true);
  });

  test('ignores findings below the chosen level', () => {
    const gate = createAlertGate();
    expect(gate({ level: 'suspicious', key: 'a' }, ON, 0)).toBe(false);
    expect(gate({ level: 'high', key: 'a' }, { ...ON, soundLevel: 'critical' }, 0)).toBe(false);
  });

  test('collapses bursts into one alert', () => {
    const gate = createAlertGate();
    expect(gate({ level: 'high', key: 'a' }, ON, 1000)).toBe(true);
    expect(gate({ level: 'critical', key: 'b' }, ON, 1000 + ALERT_MIN_GAP_MS - 1)).toBe(false);
    expect(gate({ level: 'critical', key: 'b' }, ON, 1000 + ALERT_MIN_GAP_MS)).toBe(true);
  });

  test('does not repeat the same finding within the repeat window', () => {
    const gate = createAlertGate();
    expect(gate({ level: 'high', key: 'page|x' }, ON, 0)).toBe(true);
    expect(gate({ level: 'high', key: 'page|x' }, ON, ALERT_REPEAT_MS - 1)).toBe(false);
    expect(gate({ level: 'high', key: 'page|x' }, ON, ALERT_REPEAT_MS)).toBe(true);
  });

  test('a suppressed attempt does not reset the timers', () => {
    const gate = createAlertGate();
    gate({ level: 'high', key: 'a' }, ON, 0);
    gate({ level: 'high', key: 'a' }, ON, ALERT_REPEAT_MS - 10); // suppressed
    expect(gate({ level: 'high', key: 'a' }, ON, ALERT_REPEAT_MS)).toBe(true);
  });

  test('key memory is bounded', () => {
    const gate = createAlertGate();
    for (let i = 0; i < 300; i++) gate({ level: 'high', key: `k${i}` }, ON, i * ALERT_MIN_GAP_MS);
    // k0 was evicted, so it may alert again even though it is inside the repeat window.
    expect(gate({ level: 'high', key: 'k0' }, ON, 300 * ALERT_MIN_GAP_MS)).toBe(true);
  });
});

describe('playAlertTone', () => {
  function fakeAudio() {
    const calls = { osc: [], closed: 0 };
    const param = () => ({ setValueAtTime: jest.fn(), exponentialRampToValueAtTime: jest.fn() });
    class Ctx {
      constructor() { this.currentTime = 0; this.destination = {}; }
      createOscillator() { const o = { type: '', frequency: param(), connect: jest.fn(), start: jest.fn(), stop: jest.fn() }; calls.osc.push(o); return o; }
      createGain() { return { gain: param(), connect: jest.fn() }; }
      close() { calls.closed++; return Promise.resolve(); }
    }
    return { Ctx, calls };
  }

  beforeEach(() => jest.useFakeTimers());
  afterEach(() => jest.useRealTimers());

  test('plays one note per tone step and closes the context afterwards', () => {
    const { Ctx, calls } = fakeAudio();
    const ms = playAlertTone('critical', 0.5, Ctx);
    expect(calls.osc).toHaveLength(TONES.critical.length);
    expect(calls.osc[0].frequency.setValueAtTime).toHaveBeenCalledWith(988, expect.any(Number));
    expect(ms).toBeGreaterThan(400);
    expect(calls.closed).toBe(0);
    jest.advanceTimersByTime(ms);
    expect(calls.closed).toBe(1);
  });

  test('unknown level falls back to the high tone', () => {
    const { Ctx, calls } = fakeAudio();
    playAlertTone('whatever', 0.5, Ctx);
    expect(calls.osc).toHaveLength(TONES.high.length);
  });

  test('silent when muted or when Web Audio is unavailable', () => {
    const { Ctx, calls } = fakeAudio();
    expect(playAlertTone('high', 0, Ctx)).toBe(0);
    expect(calls.osc).toHaveLength(0);
    expect(playAlertTone('high', 0.5, undefined)).toBe(0);
  });
});
