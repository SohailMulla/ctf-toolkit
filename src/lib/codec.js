// Text codecs used by the CTF toolkit. Everything runs locally in the browser.

export function utf8Bytes(str) { return new TextEncoder().encode(str); }
export function bytesToText(bytes) { return new TextDecoder('utf-8', { fatal: false }).decode(bytes); }

export function bytesToB64(bytes) {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function b64ToBytes(input) {
  let t = String(input).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (t.length % 4 === 1) throw new Error('Base64 length is not valid (extra character?)');
  while (t.length % 4) t += '=';
  const bin = atob(t);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

const b64 = {
  label: 'Base64',
  what: 'Packs bytes into 64 printable characters.',
  ctf: 'The most common wrapper in CTFs. If a string ends in = or looks like random mixed case, try Base64 first.',
  encode: (s) => bytesToB64(utf8Bytes(s)),
  decode: (s) => bytesToText(b64ToBytes(s)),
};

const hex = {
  label: 'Hex',
  what: 'Writes each byte as two hex characters.',
  ctf: 'Flags and file signatures often appear as long 0-9a-f strings. Decode to see the bytes, or to recover a file.',
  encode: (s) => [...utf8Bytes(s)].map((b) => b.toString(16).padStart(2, '0')).join(''),
  decode: (s) => {
    let t = String(s).replace(/0x/gi, '').replace(/[\s:,-]/g, '');
    if (!/^[0-9a-fA-F]*$/.test(t)) throw new Error('Not valid hex (characters outside 0-9 a-f)');
    if (t.length % 2) throw new Error('Hex needs an even number of digits');
    const out = new Uint8Array(t.length / 2);
    for (let i = 0; i < out.length; i += 1) out[i] = parseInt(t.substr(i * 2, 2), 16);
    return bytesToText(out);
  },
};

const binary = {
  label: 'Binary',
  what: 'Writes each byte as eight 0/1 bits.',
  ctf: 'Easy-tier challenges hand you 01001000 style text. Decode, then read the ASCII.',
  encode: (s) => [...utf8Bytes(s)].map((b) => b.toString(2).padStart(8, '0')).join(' '),
  decode: (s) => {
    const bits = String(s).replace(/[^01]/g, '');
    if (!bits.length) throw new Error('No 0/1 digits found');
    if (bits.length % 8) throw new Error('Bit count is not a multiple of 8');
    const out = new Uint8Array(bits.length / 8);
    for (let i = 0; i < out.length; i += 1) out[i] = parseInt(bits.substr(i * 8, 8), 2);
    return bytesToText(out);
  },
};

const url = {
  label: 'URL',
  what: 'Escapes characters as %XX so they survive a URL.',
  ctf: 'Web challenges and shared links: percent-encoded payloads hide SQLi and XSS strings. Decode to read them.',
  encode: (s) => encodeURIComponent(s),
  decode: (s) => {
    try { return decodeURIComponent(String(s).replace(/\+/g, ' ')); }
    catch (e) { throw new Error('Broken percent-encoding (a % not followed by two hex digits)'); }
  },
};

function rot13(s) {
  return String(s).replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

const atbash = {
  label: 'Atbash',
  what: 'Mirrors the alphabet: a becomes z, b becomes y.',
  ctf: 'A one-line substitution. If ROT13 and Caesar fail, Atbash often turns gibberish back into a flag.',
  encode: (s) => String(s).replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(25 - (c.charCodeAt(0) - base) + base);
  }),
  decode: (s) => atbash.encode(s),
};

const MORSE = {
  a: '.-', b: '-...', c: '-.-.', d: '-..', e: '.', f: '..-.', g: '--.', h: '....',
  i: '..', j: '.---', k: '-.-', l: '.-..', m: '--', n: '-.', o: '---', p: '.--.',
  q: '--.-', r: '.-.', s: '...', t: '-', u: '..-', v: '...-', w: '.--', x: '-..-',
  y: '-.--', z: '--..', 0: '-----', 1: '.----', 2: '..---', 3: '...--', 4: '....-',
  5: '.....', 6: '-....', 7: '--...', 8: '---..', 9: '----.',
  '.': '.-.-.-', ',': '--..--', '?': '..--..', "'": '.----.', '!': '-.-.--',
  '/': '-..-.', '(': '-.--.', ')': '-.--.-', '&': '.-...', ':': '---...',
  ';': '-.-.-.', '=': '-...-', '+': '.-.-.', '-': '-....-', _: '..--.-',
  '"': '.-..-.', $: '...-..-', '@': '.--.-.',
};
const MORSE_REV = Object.fromEntries(Object.entries(MORSE).map(([k, v]) => [v, k]));

const morse = {
  label: 'Morse',
  what: 'Dots and dashes for letters, space between letters, / between words.',
  ctf: 'Morse shows up in audio challenges and easy crypto rounds. Paste the dots and dashes and read it back.',
  encode: (s) => String(s).toLowerCase().split(/\s+/).filter(Boolean)
    .map((word) => [...word].map((ch) => MORSE[ch] || '').filter(Boolean).join(' '))
    .join(' / '),
  decode: (s) => String(s).trim().replace(/\s*\/\s*/g, ' / ')
    .split(' / ').map((word) => word.trim().split(/\s+/).filter(Boolean)
      .map((code) => MORSE_REV[code] ?? '?').join('')).join(' '),
};

export const CODECS = { base64: b64, hex, binary, url, rot13: {
  label: 'ROT13',
  what: 'Shifts every letter 13 places, so applying it twice returns the original.',
  ctf: 'Classic throwaway obfuscation. If a sentence looks scrambled but keeps word lengths, try ROT13.',
  encode: rot13, decode: rot13,
}, atbash, morse };

export function caesarShift(text, shift) {
  const n = ((shift % 26) + 26) % 26;
  return String(text).replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + n) % 26) + base);
  });
}

export function caesarBrute(text) {
  const rows = [];
  for (let shift = 0; shift < 26; shift += 1) {
    rows.push({ shift, text: caesarShift(text, shift) });
  }
  return rows;
}

// Cheap sniff of what a pasted blob probably is, used for the hint line.
export function detectEncoding(raw) {
  const s = String(raw).trim();
  if (!s) return null;
  if (/^[.\-\s/]+$/.test(s) && /[.-]/.test(s)) return 'morse';
  if (/^[01\s]+$/.test(s) && s.replace(/\s/g, '').length % 8 === 0 && s.replace(/\s/g, '').length >= 8) return 'binary';
  if (/^(0x)?[0-9a-fA-F\s:]+$/.test(s) && s.replace(/[^0-9a-fA-F]/g, '').length >= 8) return 'hex';
  if (/%[0-9a-fA-F]{2}/.test(s)) return 'url';
  if (/^[A-Za-z0-9+/=\s]+$/.test(s) && s.replace(/\s/g, '').length % 4 === 0 && /[A-Z]/.test(s) && /[a-z]/.test(s) && s.replace(/\s/g, '').length >= 8) return 'base64';
  return null;
}
