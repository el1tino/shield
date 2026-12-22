/**
 * First-run page, opened once on install. Link Shield ships without access to
 * any site, so until the user says yes here (or in the popup) nothing is
 * checked automatically. This page exists to say that and to ask.
 */
import browser from 'webextension-polyfill';
import { $ } from '../shared/util.js';

const ALL_SITES = { origins: ['<all_urls>'] };

function show(step) {
  for (const id of ['step-off', 'step-on', 'step-later']) $('#' + id).hidden = id !== step;
}

async function refresh() {
  show(await browser.permissions.contains(ALL_SITES).catch(() => false) ? 'step-on' : 'step-off');
}

function init() {
  refresh();
  $('#btn-turn-on').addEventListener('click', async () => {
    // Must run directly in the click: the browser only shows the question after a user gesture.
    const granted = await browser.permissions.request(ALL_SITES).catch(() => false);
    if (granted) { show('step-on'); return; }
    $('#error').hidden = false;
    $('#error').textContent = 'Protection is still off because the browser question was not accepted. Press the button to try again.';
  });
  $('#btn-later').addEventListener('click', () => show('step-later'));
  browser.permissions.onAdded?.addListener(refresh); // granted from the popup meanwhile
}

init();
