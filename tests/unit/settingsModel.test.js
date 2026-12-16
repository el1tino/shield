import { sanitizeSettings } from '../../src/shared/settingsModel.js';

const DEFAULTS = {
  sensitivity: 'medium', showBadges: true, showInterstitial: true, interstitialLevel: 'high', showPageBanner: true, pageBannerLevel: 'high',
  suspiciousTlds: ['zip', 'top'], shorteners: ['bit.ly'], remoteList: { enabled: false, url: '', intervalHours: 24 },
  historyEnabled: true, soundEnabled: true, soundLevel: 'high', soundVolume: 60,
};

describe('sanitizeSettings', () => {
  test('defaults pass through unchanged', () => {
    expect(sanitizeSettings({}, DEFAULTS)).toEqual(DEFAULTS);
    expect(sanitizeSettings(null, DEFAULTS)).toEqual(DEFAULTS);
  });

  test('valid user choices are kept', () => {
    const s = sanitizeSettings({ sensitivity: 'high', soundLevel: 'critical', soundEnabled: false, soundVolume: 35 }, DEFAULTS);
    expect(s).toMatchObject({ sensitivity: 'high', soundLevel: 'critical', soundEnabled: false, soundVolume: 35 });
  });

  test('unknown enum values fall back (a bogus soundLevel must not widen alerts)', () => {
    const s = sanitizeSettings({ soundLevel: 'safe', sensitivity: 'paranoid', interstitialLevel: 'safe' }, DEFAULTS);
    expect(s.soundLevel).toBe('high');
    expect(s.sensitivity).toBe('medium');
    expect(s.interstitialLevel).toBe('high');
  });

  test('booleans must be real booleans', () => {
    expect(sanitizeSettings({ showBadges: 'false', soundEnabled: 0 }, DEFAULTS)).toMatchObject({ showBadges: true, soundEnabled: true });
  });

  test('volume is clamped and rounded; junk falls back', () => {
    expect(sanitizeSettings({ soundVolume: '150' }, DEFAULTS).soundVolume).toBe(100);
    expect(sanitizeSettings({ soundVolume: -4 }, DEFAULTS).soundVolume).toBe(0);
    expect(sanitizeSettings({ soundVolume: 42.6 }, DEFAULTS).soundVolume).toBe(43);
    expect(sanitizeSettings({ soundVolume: 'loud' }, DEFAULTS).soundVolume).toBe(60);
  });

  test('lists are normalised, de-duplicated and stripped of junk', () => {
    const s = sanitizeSettings({ suspiciousTlds: ['.ZIP', 'zip', ' top ', '<script>', ''], shorteners: 'bit.ly' }, DEFAULTS);
    expect(s.suspiciousTlds).toEqual(['zip', 'top']);
    expect(s.shorteners).toEqual(['bit.ly']);
  });

  test('remote feed config is coerced', () => {
    const s = sanitizeSettings({ remoteList: { enabled: 'yes', url: '  https://x.example/list.txt ', intervalHours: 99999 } }, DEFAULTS);
    expect(s.remoteList).toEqual({ enabled: false, url: 'https://x.example/list.txt', intervalHours: 720 });
    expect(sanitizeSettings({ remoteList: { intervalHours: 'abc' } }, DEFAULTS).remoteList.intervalHours).toBe(24);
    expect(sanitizeSettings({ remoteList: 'nope' }, DEFAULTS).remoteList).toEqual(DEFAULTS.remoteList);
  });
});
