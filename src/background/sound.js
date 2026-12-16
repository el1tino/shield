/**
 * Audible alerts for dangerous detections. Policy lives in shared/alertPolicy
 * (pure, tested); this file only decides *how* to make a sound per browser.
 */
import browser from 'webextension-polyfill';
import { MSG } from '../shared/messages.js';
import { getSettings } from '../shared/storage.js';
import { createAlertGate } from '../shared/alertPolicy.js';
import { playAlertTone } from '../shared/alertTone.js';

const OFFSCREEN_PATH = 'offscreen/offscreen.html';
let gate = createAlertGate();
let creating = null;
// Test hook (e2e build only): start each test with a fresh rate limiter.
if (__E2E__) globalThis.__resetAlertGate = () => { gate = createAlertGate(); globalThis.__lastAlert = undefined; };

async function ensureOffscreenDocument() {
  const url = browser.runtime.getURL(OFFSCREEN_PATH);
  const existing = await chrome.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT'], documentUrls: [url] });
  if (existing.length) return;
  // Only one offscreen document may exist; share an in-flight creation.
  creating ||= chrome.offscreen.createDocument({
    url: OFFSCREEN_PATH,
    reasons: ['AUDIO_PLAYBACK'],
    justification: 'Play a short alert tone when Link Shield detects a phishing page or blocks a dangerous link.',
  }).finally(() => { creating = null; });
  await creating;
}

export async function playAlert(level, volume) {
  if (__BROWSER__ === 'chrome') {
    await ensureOffscreenDocument();
    return browser.runtime.sendMessage({ target: 'offscreen', type: MSG.PLAY_ALERT_SOUND, level, volume });
  }
  return { ok: true, ms: playAlertTone(level, volume) };
}

/**
 * @param {{level:string, key:string}} finding  key identifies the finding for de-duplication
 */
export async function maybeAlert(finding) {
  try {
    const settings = await getSettings();
    if (!gate(finding, settings)) return false;
    const result = await playAlert(finding.level, (settings.soundVolume ?? 60) / 100);
    if (__E2E__) globalThis.__lastAlert = { ...finding, result };
    return true;
  } catch (err) {
    console.warn('[link-shield] alert sound failed:', err?.message || err);
    return false;
  }
}
