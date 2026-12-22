/**
 * Link Shield — heuristic engine constants.
 *
 * Everything in this file is plain data so the lists can be reviewed, tuned
 * and (where noted) overridden from the Options page without touching code.
 *
 * NOTE: this module must stay DOM-independent. It is imported by the content
 * script, the background worker, the extension pages *and* the Jest suite.
 */

/**
 * Brands that phishing campaigns impersonate most often. `token` is the
 * lower-case name we look for inside hostnames, anchor text, page titles and
 * meta tags; `domains` are the registrable domains the brand legitimately
 * owns. A hostname that *mentions* a brand but is not one of its domains is
 * treated as a possible impersonation.
 *
 * Keep tokens >= 4 chars where possible: shorter tokens (ups, hsbc) are only
 * matched as whole labels to avoid false positives on unrelated words.
 *
 * `generic: true` marks brand names that are also ordinary words (apple,
 * chase, outlook, steam…). For those the engine skips fuzzy matching (edit
 * distance, substring) and only reacts to exact or homoglyph-equal labels, or
 * to the brand combined with credential keywords — otherwise phase.com,
 * outlookindia.com or steamboat.com would all look like typosquats.
 */
export const BRANDS = [
  { token: 'paypal', domains: ['paypal.com', 'paypal.me'] },
  // assetDomains: CDNs that serve the brand's own sign-in page. A page on any
  // other domain that loads from them is a copied (or reverse-proxied) login.
  { token: 'microsoft', assetDomains: ['msftauth.net', 'msauth.net', 'msauthimages.net'], domains: ['microsoft.com', 'asp.net', 'dot.net', 'visualstudio.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com', 'office365.com', 'msn.com', 'windows.com', 'xbox.com', 'azure.com', 'sharepoint.com', 'onedrive.com', 'bing.com', 'skype.com'] },
  { token: 'office365', domains: ['office.com', 'microsoft.com', 'office365.com'] },
  { token: 'outlook', generic: true, domains: ['outlook.com', 'live.com', 'microsoft.com', 'office.com'] },
  { token: 'google', domains: ['google.com', 'gmail.com', 'youtube.com', 'goo.gl', 'googleapis.com', 'gstatic.com', 'withgoogle.com', 'google.co.uk', 'google.de', 'google.fi', 'google.fr', 'google.es', 'google.it', 'google.nl', 'google.be', 'google.at', 'google.ch', 'google.ie', 'google.pt', 'google.pl', 'google.se', 'google.dk', 'google.no', 'google.ca', 'google.com.au', 'google.com.br', 'google.com.mx', 'google.co.in', 'google.co.jp', 'googleusercontent.com', 'g.co', 'goog'] },
  { token: 'gmail', domains: ['google.com', 'gmail.com'] },
  { token: 'youtube', domains: ['youtube.com', 'youtu.be', 'google.com'] },
  { token: 'apple', generic: true, domains: ['apple.com', 'icloud.com', 'itunes.com', 'me.com'] },
  { token: 'icloud', domains: ['icloud.com', 'apple.com'] },
  { token: 'amazon', domains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr', 'amazon.ca', 'amazon.co.jp', 'amazon.es', 'amazon.it', 'amazon.nl', 'amazon.se', 'amazon.pl', 'amazon.ie', 'amazon.com.be', 'amazon.com.tr', 'amazon.com.au', 'amazon.com.br', 'amazon.com.mx', 'amazon.in', 'amazon.sg', 'amazon.ae', 'amazon.sa', 'amazon.eg', 'amazon.co.za', 'aws.amazon.com', 'amazonaws.com', 'primevideo.com', 'a.co', 'amzn.to', 'amzn.com'] },
  { token: 'facebook', domains: ['facebook.com', 'fb.com', 'fb.me', 'meta.com', 'messenger.com', 'fbcdn.net'] },
  { token: 'instagram', domains: ['instagram.com', 'meta.com'] },
  { token: 'whatsapp', domains: ['whatsapp.com', 'wa.me', 'meta.com'] },
  { token: 'netflix', domains: ['netflix.com'] },
  { token: 'linkedin', domains: ['linkedin.com', 'lnkd.in'] },
  { token: 'twitter', domains: ['twitter.com', 'x.com', 't.co'] },
  { token: 'dropbox', domains: ['dropbox.com', 'dropboxusercontent.com'] },
  { token: 'github', domains: ['github.com', 'github.io', 'githubusercontent.com'] },
  { token: 'adobe', generic: true, domains: ['adobe.com', 'acrobat.com'] },
  { token: 'docusign', domains: ['docusign.com', 'docusign.net'] },
  { token: 'okta', domains: ['okta.com', 'oktacdn.com'] },
  { token: 'zoom', generic: true, domains: ['zoom.us', 'zoom.com'] },
  { token: 'spotify', domains: ['spotify.com'] },
  { token: 'ebay', domains: ['ebay.com', 'ebay.co.uk', 'ebay.de', 'ebay.fr', 'ebay.it', 'ebay.es', 'ebay.nl', 'ebay.be', 'ebay.at', 'ebay.ch', 'ebay.ie', 'ebay.pl', 'ebay.ca', 'ebay.com.au', 'ebay.com.hk', 'ebay.com.sg', 'ebay.com.my', 'ebay.ph'] },
  { token: 'walmart', domains: ['walmart.com', 'walmart.ca', 'walmart.com.mx'] },
  { token: 'coinbase', domains: ['coinbase.com'] },
  { token: 'binance', domains: ['binance.com'] },
  { token: 'metamask', domains: ['metamask.io'] },
  { token: 'steam', generic: true, domains: ['steampowered.com', 'steamcommunity.com', 'steamgames.com'] },
  { token: 'discord', domains: ['discord.com', 'discord.gg', 'discordapp.com'] },
  { token: 'telegram', domains: ['telegram.org', 't.me', 'telegram.me'] },
  { token: 'chase', generic: true, domains: ['chase.com', 'jpmorgan.com', 'jpmorganchase.com'] },
  { token: 'wellsfargo', domains: ['wellsfargo.com'] },
  { token: 'bankofamerica', domains: ['bankofamerica.com', 'bofa.com'] },
  { token: 'citibank', domains: ['citi.com', 'citibank.com', 'citigroup.com', 'citibank.com.sg', 'citibank.com.hk'] },
  { token: 'barclays', domains: ['barclays.co.uk', 'barclays.com'] },
  { token: 'hsbc', domains: ['hsbc.com', 'hsbc.co.uk', 'hsbc.com.hk', 'hsbc.com.sg', 'hsbc.com.au', 'hsbc.com.mx', 'hsbc.com.my', 'hsbc.co.in', 'hsbc.ae'] },
  { token: 'santander', domains: ['santander.com', 'santander.co.uk', 'santander.com.br', 'santander.de', 'santander.pt', 'santander.com.mx', 'santander.cl', 'santander.com.ar', 'bancosantander.es'] },
  { token: 'revolut', domains: ['revolut.com'] },
  { token: 'nordea', domains: ['nordea.com', 'nordea.fi', 'nordea.se', 'nordea.dk', 'nordea.no'] },
  { token: 'danskebank', domains: ['danskebank.com', 'danskebank.fi', 'danskebank.dk', 'danskebank.se', 'danskebank.no', 'danskebank.co.uk'] },
  { token: 'fedex', domains: ['fedex.com'] },
  { token: 'dhl', domains: ['dhl.com', 'dhl.de', 'dhlparcel.nl', 'dhl.co.uk'] },
  { token: 'usps', domains: ['usps.com'] },
  { token: 'ups', domains: ['ups.com'] },
  { token: 'posti', generic: true, domains: ['posti.fi', 'posti.com'] },
  { token: 'postnord', domains: ['postnord.com', 'postnord.se', 'postnord.fi', 'postnord.dk', 'postnord.no'] },
  { token: 'irs', domains: ['irs.gov'] },
  { token: 'verohallinto', domains: ['vero.fi'] },
  { token: 'omakanta', domains: ['kanta.fi'] },
  { token: 'kela', generic: true, domains: ['kela.fi'] },
];

/** How a brand is written for people. Anything not listed is just capitalised. */
const BRAND_NAMES = {
  paypal: 'PayPal', office365: 'Office 365', youtube: 'YouTube', icloud: 'iCloud', whatsapp: 'WhatsApp', linkedin: 'LinkedIn',
  github: 'GitHub', docusign: 'DocuSign', ebay: 'eBay', metamask: 'MetaMask', wellsfargo: 'Wells Fargo', bankofamerica: 'Bank of America',
  hsbc: 'HSBC', danskebank: 'Danske Bank', fedex: 'FedEx', dhl: 'DHL', usps: 'USPS', ups: 'UPS', postnord: 'PostNord', irs: 'the IRS',
};
export function brandName(brand) {
  return BRAND_NAMES[brand.token] || brand.token[0].toUpperCase() + brand.token.slice(1);
}

/**
 * Registrable domains the engine treats as "known good" for brand checks
 * (union of all brand domains). Built once so lookups are O(1).
 */
export const KNOWN_BRAND_DOMAINS = new Set(BRANDS.flatMap((b) => b.domains));

/**
 * TLDs with a disproportionate share of abuse relative to legitimate use.
 * Sources: Spamhaus "most abused TLDs", Interisle "Phishing Landscape",
 * plus .zip/.mov which collide with file extensions. User-configurable.
 */
export const DEFAULT_SUSPICIOUS_TLDS = [
  'zip', 'mov', 'top', 'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'buzz', 'icu',
  'cam', 'rest', 'monster', 'click', 'link', 'work', 'live', 'sbs', 'cfd',
  'quest', 'bond', 'lol', 'cyou', 'fit', 'surf', 'gdn', 'loan', 'men',
  'win', 'bid', 'stream', 'download', 'racing', 'party', 'review', 'trade',
  'date', 'science', 'accountant', 'accountants', 'faith', 'cricket',
  'country', 'kim', 'pw', 'cc', 'su', 'ws',
];

/** Public URL shorteners — the destination is hidden until clicked. */
export const DEFAULT_SHORTENERS = [
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'cutt.ly', 'rebrand.ly', 'shorturl.at', 'tiny.cc', 'rb.gy', 'lnkd.in',
  't.ly', 'bl.ink', 'short.io', 'shorte.st', 'adf.ly', 'bit.do', 'v.gd',
  'qr.ae', 's.id', 'trib.al', 'soo.gd', 'clck.ru', 'urlz.fr', 'lc.chat',
  'x.co', 'tr.im', 'u.to', 'fb.me', 'amzn.to', 'youtu.be',
];

/**
 * Words that appear far more often in phishing URLs than in benign ones.
 * On their own they are weak evidence (every real site has a login page),
 * so they mostly *amplify* other signals such as a brand mismatch.
 */
export const SUSPICIOUS_KEYWORDS = [
  'login', 'log-in', 'signin', 'sign-in', 'verify', 'verification',
  'secure', 'security', 'confirm', 'update', 'account', 'password',
  'billing', 'invoice', 'payment', 'wallet', 'recover', 'unlock',
  'suspended', 'limited', 'validate', 'authenticate', 'webscr', 'reset',
  'alert', 'unusual', 'activity', 'support', 'helpdesk', 'bonus', 'prize',
  'gift', 'reward', 'claim', 'urgent', 'expire',
];

/**
 * Homoglyph map used for typosquat normalisation. Maps characters that
 * attackers substitute for Latin letters (digits, look-alike Latin and
 * Cyrillic/Greek letters) back to the letter they imitate.
 */
export const HOMOGLYPHS = {
  '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '9': 'g',
  'vv': 'w', 'rn': 'm', 'cl': 'd',
  // Cyrillic
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
  'і': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w',
  'ѵ': 'v', 'ӏ': 'l', 'к': 'k', 'т': 't', 'м': 'm', 'н': 'h', 'в': 'b',
  // Greek
  'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'ι': 'i', 'κ': 'k', 'τ': 't',
  'χ': 'x', 'υ': 'y', 'ε': 'e',
  // Latin with diacritics / special forms
  'ı': 'i', 'ł': 'l', 'ǝ': 'e', 'ɡ': 'g', 'ɑ': 'a', 'ⅼ': 'l', 'ⅰ': 'i',
  'ß': 'ss', 'œ': 'oe', 'æ': 'ae',
};

/**
 * Weights (points out of 100) for each heuristic. Scores are additive and
 * clamp at 100. The numbers encode *how often the signal alone indicates
 * phishing*: a cross-origin password form is near-certain; a shortener is
 * just "destination unknown".
 */
export const WEIGHTS = {
  // per-link
  REDIRECT_VIA: 10,          // destination hidden in a query parameter (open redirect / tracker)
  OAUTH_REDIRECT: 30,        // identity-provider sign-in link that forwards to an outside site
  OAUTH_SILENT: 15,          // ... with prompt=none: the user never sees a real sign-in page
  TYPOSQUAT: 45,
  HOMOGRAPH: 35,
  HOMOGRAPH_BRAND: 55,
  IP_LITERAL: 30,
  SUSPICIOUS_TLD: 15,
  SHORTENER: 15,
  AT_SIGN: 30,
  EXCESSIVE_SUBDOMAINS: 15,
  EXCESSIVE_SUBDOMAINS_SEVERE: 25,
  TEXT_HREF_MISMATCH: 35,
  BRAND_IN_URL_MISMATCH: 30,
  BRAND_IN_TEXT_MISMATCH: 25,
  KEYWORDS_WITH_BRAND: 15,
  KEYWORDS_ALONE: 8,
  INSECURE_SCHEME_WITH_KEYWORDS: 10,
  NON_STANDARD_PORT: 10,
  // page-level
  CROSS_ORIGIN_PASSWORD_FORM: 70,
  INSECURE_PASSWORD_FORM: 40,
  CONTEXT_MENU_BLOCKED: 15,
  KEYDOWN_BLOCKED: 10,
  BRAND_IMPERSONATION: 45,
  PASSWORD_FORM_ON_FLAGGED_URL: 20,
};

/**
 * What the user reads for every reason id. `label` is written for someone who
 * does not know what a domain or TLS is; the technical specifics go in each
 * reason's `detail`, and `help` explains the technique.
 */
export const REASON_LABELS = {
  'redirect-via': { label: 'Sends you through another site first', help: 'The real destination is passed as a parameter to an intermediate site, which forwards you there.' },
  'oauth-redirect': { label: 'Real sign-in link that forwards you to an outside site', help: 'The link starts on a real sign-in page (e.g. Microsoft) but is set up to send you on to an unrelated site, a trick used by account-takeover kits.' },
  'typosquat': { label: 'Address imitates a well-known company', help: 'The domain closely resembles a well-known brand but is not owned by it (typosquatting).' },
  'homograph': { label: 'Address uses look-alike letters', help: 'The domain uses non-Latin characters (punycode) that can be made to look like Latin letters.' },
  'homograph-brand': { label: 'Address uses look-alike letters to imitate a company', help: 'After decoding, the domain visually mimics a well-known brand (homograph attack).' },
  'ip-literal': { label: 'Address is just numbers, not a name', help: 'Legitimate services almost never link users to bare IP addresses.' },
  'suspicious-tld': { label: 'Address ending often used in scams', help: 'This top-level domain is disproportionately used for phishing and malware.' },
  'shortener': { label: 'Short link that hides where it goes', help: 'The real destination is hidden behind a redirect service.' },
  'at-sign': { label: 'Misleading "@" in the address', help: 'Everything before "@" is ignored by the browser; the real host comes after it.' },
  'excessive-subdomains': { label: 'Unusually long, layered address', help: 'Deeply nested subdomains are used to push a fake brand name into the visible part of the URL.' },
  'text-href-mismatch': { label: 'Link says one site but opens another', help: 'The visible link shows one domain but actually points somewhere else.' },
  'brand-url-mismatch': { label: 'Company name in the address, but not their site', help: 'The URL mentions a brand it does not belong to.' },
  'brand-text-mismatch': { label: 'Link names a company but goes elsewhere', help: 'The link claims to be a brand but points to an unrelated domain.' },
  'suspicious-keywords': { label: 'Address uses words like "login" or "verify"', help: 'Words like "login", "verify" or "secure" are common in phishing URLs.' },
  'insecure-scheme': { label: 'Sign-in address without encryption', help: 'A login-related page served over plain HTTP, without TLS.' },
  'non-standard-port': { label: 'Unusual connection port', help: 'Unusual ports often indicate ad-hoc attacker infrastructure.' },
  'cross-origin-password-form': { label: 'Sends your password to a different site', help: 'Credentials typed here are sent to a different site than the one you are on.' },
  'insecure-password-form': { label: 'Password would be sent without encryption', help: 'The page or its form uses plain HTTP, so credentials can be read in transit.' },
  'context-menu-blocked': { label: 'Page blocks right-click', help: 'Phishing kits often block the context menu to hinder inspection.' },
  'keydown-blocked': { label: 'Page blocks keyboard shortcuts', help: 'DevTools / view-source shortcuts are being suppressed.' },
  'brand-impersonation': { label: 'Looks like a well-known company, but is not their site', help: 'The page presents itself as a known brand while living on an unrelated domain.' },
  'password-form-on-flagged-url': { label: 'Asks for a password at a suspicious address', help: 'The page collects a password and its own address already looks suspicious.' },
  'threat-list': { label: 'On your threat list', help: 'This indicator was added to your custom threat list.' },
  'whitelisted': { label: 'You trust this site', help: 'You marked this domain as trusted.' },
};

/** Default thresholds by sensitivity setting (score >= value => level). */
export const SENSITIVITY_PRESETS = {
  low: { suspicious: 45, high: 70, critical: 90 },
  medium: { suspicious: 30, high: 60, critical: 80 },
  high: { suspicious: 20, high: 45, critical: 70 },
};

export const LEVELS = ['safe', 'suspicious', 'high', 'critical'];
