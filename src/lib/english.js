// Frequency-based English scoring. Used to rank Caesar shifts and XOR keys.
const FREQ = {
  a: 8.17, b: 1.49, c: 2.78, d: 4.25, e: 12.7, f: 2.23, g: 2.02, h: 6.09,
  i: 6.97, j: 0.15, k: 0.77, l: 4.03, m: 2.41, n: 6.75, o: 7.51, p: 1.93,
  q: 0.1, r: 5.99, s: 6.33, t: 9.06, u: 2.76, v: 0.98, w: 2.36, x: 0.15,
  y: 1.97, z: 0.07,
};

const COMMON = [
  'the', 'and', 'that', 'have', 'for', 'not', 'with', 'you', 'this', 'but',
  'his', 'from', 'they', 'her', 'she', 'will', 'one', 'all', 'would', 'there',
  'their', 'what', 'out', 'about', 'who', 'get', 'which', 'when', 'make', 'can',
  'like', 'time', 'just', 'him', 'know', 'take', 'people', 'into', 'year', 'your',
  'good', 'some', 'could', 'them', 'see', 'other', 'than', 'then', 'now', 'look',
  'only', 'come', 'its', 'over', 'think', 'also', 'back', 'after', 'use', 'two',
  'how', 'our', 'work', 'first', 'well', 'way', 'even', 'new', 'want', 'because',
  'any', 'these', 'give', 'day', 'most', 'us', 'is', 'are', 'was', 'were', 'be',
  'flag', 'ctf', 'secret', 'password', 'admin', 'key', 'user', 'login', 'token',
];

const FLAG_RE = /(?:flag|ctf|picoctf|htb|thm|actf|dctf|nite|irisctf|uiuctf|csctf)\{[^}]{1,300}\}/gi;
const GENERIC_FLAG_RE = /\b[a-z0-9_]{2,12}\{[^\s{}]{4,300}\}/g;

export function findFlags(text) {
  if (!text) return [];
  const hits = new Set();
  for (const re of [FLAG_RE, GENERIC_FLAG_RE]) {
    const m = String(text).match(re);
    if (m) m.forEach((x) => hits.add(x));
  }
  return [...hits];
}

// Per-character log-probability with hard penalties for non-printables.
export function scoreText(input) {
  if (!input) return 0;
  const s = String(input);
  let sum = 0;
  let n = 0;
  for (const ch of s) {
    const code = ch.codePointAt(0);
    n += 1;
    if (ch === ' ' || ch === '\n' || ch === '\t') { sum += Math.log10(0.16); continue; }
    const lower = ch.toLowerCase();
    if (FREQ[lower] !== undefined) { sum += Math.log10(FREQ[lower] / 100); continue; }
    if (code >= 48 && code <= 57) { sum += Math.log10(0.012); continue; }
    if (code >= 33 && code <= 126) { sum += Math.log10(0.004); continue; }
    if (code > 126) { sum += Math.log10(0.0005); continue; }
    sum += -8;
  }
  const avg = sum / Math.max(n, 1);
  let score = (avg + 3.2) * 45;

  // Word-shape bonuses: common words, and CTF flag braces.
  const words = s.toLowerCase().match(/[a-z]+/g) || [];
  let bonus = 0;
  for (const w of words) if (COMMON.includes(w)) bonus += 1.4;
  if (findFlags(s).length) bonus += 12;
  if (/\d{1,4}\s?(am|pm)\b/i.test(s)) bonus += 2;
  score += Math.min(bonus, 22);

  return Math.max(0, Math.min(100, Math.round(score)));
}

export function isMostlyPrintable(bytes) {
  if (!bytes || !bytes.length) return true;
  let printable = 0;
  const limit = Math.min(bytes.length, 4096);
  for (let i = 0; i < limit; i += 1) {
    const b = bytes[i];
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126)) printable += 1;
  }
  return printable / limit > 0.85;
}
