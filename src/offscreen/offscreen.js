/**
 * Chrome only. An MV3 service worker has no DOM and cannot play audio, so the
 * background opens this hidden offscreen document (reason AUDIO_PLAYBACK) and
 * asks it to play the alert tone. Firefox's background is an event page with
 * a DOM and plays the tone itself.
 */
import browser from 'webextension-polyfill';
import { MSG } from '../shared/messages.js';
import { playAlertTone } from '../shared/alertTone.js';

browser.runtime.onMessage.addListener((msg, sender) => {
  if (msg?.target !== 'offscreen' || msg.type !== MSG.PLAY_ALERT_SOUND) return undefined;
  // Only the extension's own background (no tab) may trigger playback.
  if (sender.id !== browser.runtime.id || sender.tab) return undefined;
  const ms = playAlertTone(msg.level === 'critical' ? 'critical' : 'high', msg.volume);
  return Promise.resolve({ ok: true, ms });
});
