/**
 * Public surface of the Link Shield heuristic engine.
 * DOM-free; safe to import from the content script, background worker,
 * extension pages and Jest.
 */
export * from './constants.js';
export * from './url.js';
export * from './heuristics.js';
export * from './pageSignals.js';
export * from './threatlist.js';
export * from './score.js';
