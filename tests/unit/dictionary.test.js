/**
 * False-positive regression against ~275,000 English words.
 *
 * Every word is scored as "<word>.com". A typosquat rule that is too loose
 * shows up here immediately (before tightening, 103 words were flagged:
 * finance→binance, revolution→revolut, telegram.com, discordant…).
 * The few that remain are genuine one-letter typos of a brand.
 */
import { createRequire } from 'node:module';
import { createRules, scoreLink } from '../../src/engine/score.js';

const require = createRequire(import.meta.url);
const words = require('an-array-of-english-words');

const KNOWN_RESIDUALS = ['papal', 'revolt', 'titter'];

test('English words as .com domains are not flagged as typosquats', () => {
  const rules = createRules();
  const flagged = words
    .filter((w) => w.length >= 4 && /^[a-z]+$/.test(w))
    .filter((w) => scoreLink({ href: `https://${w}.com/` }, rules).reasons.some((r) => r.id === 'typosquat'));
  expect(flagged.filter((w) => !KNOWN_RESIDUALS.includes(w))).toEqual([]);
}, 60_000);
