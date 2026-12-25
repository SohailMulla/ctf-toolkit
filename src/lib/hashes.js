import { md5Hex } from './md5.js';

const subtle = globalThis.crypto && globalThis.crypto.subtle;

export const ALGOS = [
  { id: 'md5', label: 'MD5', bits: 128 },
  { id: 'sha1', label: 'SHA-1', bits: 160 },
  { id: 'sha256', label: 'SHA-256', bits: 256 },
];

export async function hashHex(algo, text) {
  if (algo === 'md5') return md5Hex(text);
  const buf = await subtle.digest(algo === 'sha1' ? 'SHA-1' : 'SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

const HEX_RE = /^[0-9a-f]+$/i;
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function hexBits(len) { return len * 4; }

const HEX_RULES = [
  { len: 32, bits: 128, names: ['MD5', 'NTLM', 'MD4'], why: '128-bit digest' },
  { len: 40, bits: 160, names: ['SHA-1', 'MySQL5 (SHA-1)', 'RIPEMD-160'], why: '160-bit digest' },
  { len: 56, bits: 224, names: ['SHA-224', 'SHA3-224'], why: '224-bit digest' },
  { len: 64, bits: 256, names: ['SHA-256', 'SHA3-256', 'BLAKE2s-256'], why: '256-bit digest' },
  { len: 96, bits: 384, names: ['SHA-384', 'SHA3-384'], why: '384-bit digest' },
  { len: 128, bits: 512, names: ['SHA-512', 'SHA3-512', 'BLAKE2b-512'], why: '512-bit digest' },
];

export function identifyHash(raw) {
  const input = String(raw || '').trim();
  if (!input) return { normalized: '', candidates: [], notes: [] };
  const notes = [];
  let value = input;
  const prefix = value.match(/^([a-z0-9-]{3,10})\s*[:=]\s*(.+)$/i);
  let claimed = null;
  if (prefix) { claimed = prefix[1].toLowerCase(); value = prefix[2].trim(); notes.push(`The string is labelled "${claimed}:", which is a hint, not proof.`); }
  if (/^0x/i.test(value)) { value = value.slice(2); notes.push('Leading 0x stripped: it is a hex prefix, not part of the digest.'); }

  const candidates = [];
  const add = (name, confidence, why) => candidates.push({ name, confidence, why });

  // Structured formats first: their prefixes are decisive.
  const structured = [
    [/^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$/, 'bcrypt', 'strong', 'Starts with $2b$/$2a$ and a cost factor: bcrypt\'s own format, salt included.'],
    [/^\$argon2(id|i|d)\$/, 'Argon2', 'strong', 'The $argon2 prefix is Argon2 (id = hybrid, i = Argon2i, d = Argon2d).'],
    [/^\$6\$/, 'SHA-512 crypt', 'strong', 'The $6$ prefix is the Unix SHA-512 crypt format (Linux /etc/shadow).'],
    [/^\$5\$/, 'SHA-256 crypt', 'strong', 'The $5$ prefix is the Unix SHA-256 crypt format.'],
    [/^\$1\$/, 'MD5 crypt', 'strong', 'The $1$ prefix is the Unix MD5 crypt format, not a plain MD5 hex digest.'],
    [/^\$y\$/, 'yescrypt', 'strong', 'The $y$ prefix is yescrypt, the modern default on many Linux systems.'],
    [/^\$P\$|^\$H\$/, 'phpass (WordPress)', 'strong', 'The $P$/$H$ prefix is phpass, which WordPress and phpBB store for user passwords.'],
    [/^\*[0-9A-F]{40}$/, 'MySQL5 native', 'strong', 'Starts with * followed by 40 uppercase hex: MySQL\'s PASSWORD() output (SHA-1 with a marker).'],
    [/^\{(SSHA|SHA|MD5|SMD5)\}/i, 'LDAP {SSHA}/{SHA}/{MD5}', 'strong', 'The {SCHEME} prefix is an LDAP password hash label; SSHA is salted SHA-1.'],
    [/^(pbkdf2_sha256|sha1|md5|bcrypt)\$/, 'Django password hash', 'strong', 'The "algorithm$iterations$salt$hash" layout is Django\'s stored password format.'],
  ];
  for (const [re, name, confidence, why] of structured) {
    if (re.test(value)) add(name, confidence, why);
  }
  if (candidates.length) return { normalized: value, candidates, notes };

  const isHex = HEX_RE.test(value);
  const isB64 = B64_RE.test(value);

  if (isHex) {
    const rule = HEX_RULES.find((r) => r.len === value.length);
    if (rule) {
      rule.names.forEach((n, i) => add(n, i === 0 ? 'likely' : 'possible',
        `${value.length} hex characters = ${hexBits(value.length)} bits, exactly the ${rule.why}${i === 0 ? '' : ' (same length, so the shape alone cannot separate these)'}.`));
      if (value.length === 32) notes.push('32 hex chars is also what NTLM (Windows account passwords) produces, and what MD4 produces. If the challenge mentions Windows or Active Directory, try NTLM.');
      if (value.length === 40) notes.push('40 hex chars is SHA-1. Unsalted SHA-1 of a common word is usually crackable in seconds.');
      if (value.length === 64) notes.push('64 hex chars is SHA-256. Also check for SHA-256 of a short string with a known salt prefix.');
    } else if (value.length === 16) {
      add('CRC-64 / xxHash64 / truncated hash', 'possible', '16 hex characters = 64 bits: a checksum or a truncated digest, not a standard password hash.');
    } else if (value.length === 8) {
      add('CRC-32', 'possible', '8 hex characters = 32 bits: almost certainly a checksum such as CRC-32.');
    } else if (value.length === 13) {
      add('DES crypt (Unix)', 'likely', '13 characters of crypt base64 is the old DES crypt format; only the first 8 password characters matter.');
    } else if (value.length % 2 === 0) {
      add('Unknown hex digest', 'possible', `${value.length} hex characters = ${hexBits(value.length)} bits, which matches no common hash output size. It may be truncated, doubled, or a file signature.`);
    }
  } else if (isB64) {
    const bytes = Math.floor((value.replace(/=+$/, '').length * 6) / 8);
    const byBytes = { 16: ['MD5 (base64)', 'NTLM (base64)'], 20: ['SHA-1 (base64)'], 28: ['SHA-224 (base64)'], 32: ['SHA-256 (base64)'], 48: ['SHA-384 (base64)'], 64: ['SHA-512 (base64)'] };
    if (byBytes[bytes]) {
      byBytes[bytes].forEach((n, i) => add(n, i === 0 ? 'likely' : 'possible',
        `${value.replace(/=+$/, '').length} base64 characters decode to ${bytes} bytes, the ${bytes * 8}-bit digest size. Some tools store hashes base64-encoded instead of hex.`));
      notes.push('To crack a base64 digest, decode it to hex first: a hex target is what the cracker compares against.');
    } else {
      add('Not a hash', 'possible', `${bytes} bytes of base64 does not match a standard digest size. It may be encrypted data, a token, or a flag.`);
    }
  } else {
    notes.push('The string contains characters that are neither hex nor base64, so it is probably a plaintext value, a ciphertext with symbols, or a structured token.');
  }

  if (claimed) {
    const match = candidates.find((c) => c.name.toLowerCase().replace(/[^a-z0-9]/g, '').includes(claimed.replace(/[^a-z0-9]/g, '')));
    if (match) match.confidence = 'strong';
  }
  return { normalized: value, candidates, notes };
}
