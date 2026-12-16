/**
 * Alert tone synthesised with the Web Audio API: no audio file is bundled or
 * downloaded. High = two descending notes; critical = a faster four-note
 * alternation that is harder to ignore. Each note has a short attack and an
 * exponential release so it does not click.
 */
export const TONES = {
  high: [[880, 0.13], [660, 0.18]],
  critical: [[988, 0.1], [740, 0.1], [988, 0.1], [740, 0.18]],
};

/**
 * @param {'high'|'critical'} level
 * @param {number} volume 0..1
 * @param {typeof AudioContext} [AudioCtx] injectable for tests
 * @returns {number} duration in ms (0 if audio is unavailable)
 */
export function playAlertTone(level = 'high', volume = 0.5, AudioCtx = globalThis.AudioContext) {
  if (!AudioCtx) return 0;
  const gainPeak = Math.min(1, Math.max(0, Number(volume) || 0)) * 0.4; // 0.4 = loud enough without being harsh
  if (gainPeak <= 0) return 0;
  const ctx = new AudioCtx();
  const start = ctx.currentTime + 0.02;
  let t = start;
  for (const [freq, dur] of TONES[level] || TONES.high) {
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'triangle';
    osc.frequency.setValueAtTime(freq, t);
    gain.gain.setValueAtTime(0.0001, t);
    gain.gain.exponentialRampToValueAtTime(gainPeak, t + 0.015);
    gain.gain.exponentialRampToValueAtTime(0.0001, t + dur);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(t);
    osc.stop(t + dur + 0.02);
    t += dur + 0.04;
  }
  const ms = Math.round((t - start) * 1000) + 150;
  setTimeout(() => { ctx.close?.().catch?.(() => {}); }, ms);
  return ms;
}
