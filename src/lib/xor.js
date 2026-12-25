import { scoreText, isMostlyPrintable } from './english.js';

export function xorBytes(bytes, key) {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i += 1) out[i] = bytes[i] ^ key;
  return out;
}

function renderable(bytes) {
  let s = '';
  for (const b of bytes) {
    if (b === 10 || b === 13) s += ' ';
    else if (b === 9) s += ' ';
    else if (b >= 32 && b <= 126) s += String.fromCharCode(b);
    else s += '.';
  }
  return s;
}

export function xorBrute(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const rows = [];
  for (let key = 0; key < 256; key += 1) {
    const out = xorBytes(bytes, key);
    const text = new TextDecoder('utf-8', { fatal: false }).decode(out);
    const printable = isMostlyPrintable(out);
    rows.push({
      key,
      keyHex: `0x${key.toString(16).padStart(2, '0')}`,
      keyChar: key >= 32 && key <= 126 ? String.fromCharCode(key) : '',
      score: printable ? scoreText(text) : Math.min(scoreText(text), 12),
      printable,
      text: renderable(out),
    });
  }
  rows.sort((a, b) => b.score - a.score || a.key - b.key);
  return rows;
}

// Accepts hex, or plain text; hex is detected because CTF ciphertexts are usually hex.
export function parseXorInput(raw) {
  const t = String(raw).trim();
  const cleaned = t.replace(/0x/gi, '').replace(/[\s:,-]/g, '');
  if (cleaned.length >= 8 && /^[0-9a-fA-F]+$/.test(cleaned) && cleaned.length % 2 === 0) {
    const bytes = new Uint8Array(cleaned.length / 2);
    for (let i = 0; i < bytes.length; i += 1) bytes[i] = parseInt(cleaned.substr(i * 2, 2), 16);
    return { bytes, wasHex: true };
  }
  return { bytes: new TextEncoder().encode(t), wasHex: false };
}
