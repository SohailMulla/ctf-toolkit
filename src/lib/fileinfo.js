import { md5Hex } from './md5.js';
import { findFlags } from './english.js';

const SIGS = [
  { hex: '89504e470d0a1a0a', type: 'PNG image', mime: 'image/png', ext: 'png', why: 'The 8-byte PNG signature 89 50 4E 47 0D 0A 1A 0A.' },
  { hex: 'ffd8ff', type: 'JPEG image', mime: 'image/jpeg', ext: 'jpg', why: 'JPEG files start with FF D8 FF (start-of-image marker).' },
  { hex: '47494638', type: 'GIF image', mime: 'image/gif', ext: 'gif', why: 'The ASCII signature "GIF8" (GIF87a or GIF89a).' },
  { hex: '25504446', type: 'PDF document', mime: 'application/pdf', ext: 'pdf', why: 'Starts with the ASCII "%PDF".' },
  { hex: '504b0304', type: 'ZIP archive', mime: 'application/zip', ext: 'zip', why: 'PK\\x03\\x04: a ZIP local file header. Office files, APKs and JARs are ZIPs underneath.' },
  { hex: '504b0506', type: 'ZIP archive (empty)', mime: 'application/zip', ext: 'zip', why: 'PK\\x05\\x06 is an empty ZIP end-of-central-directory record.' },
  { hex: '1f8b08', type: 'GZIP archive', mime: 'application/gzip', ext: 'gz', why: 'GZIP magic 1F 8B with deflate compression.' },
  { hex: '7f454c46', type: 'ELF executable', mime: 'application/x-elf', ext: 'elf', why: 'ELF magic 7F 45 4C 46: a Linux binary. Reverse-engineering challenge material.' },
  { hex: '4d5a', type: 'Windows PE executable', mime: 'application/x-msdownload', ext: 'exe', why: '"MZ" is the DOS stub at the start of every Windows .exe/.dll.' },
  { hex: '526172211a07', type: 'RAR archive', mime: 'application/vnd.rar', ext: 'rar', why: 'RAR 5 signature 52 61 72 21 1A 07.' },
  { hex: '377abcaf271c', type: '7-Zip archive', mime: 'application/x-7z-compressed', ext: '7z', why: '7-Zip signature 37 7A BC AF 27 1C.' },
  { hex: '425a68', type: 'BZIP2 archive', mime: 'application/x-bzip2', ext: 'bz2', why: 'BZIP2 magic "BZh".' },
  { hex: 'fd377a585a00', type: 'XZ archive', mime: 'application/x-xz', ext: 'xz', why: 'XZ magic FD 37 7A 58 5A 00.' },
  { hex: '424d', type: 'BMP image', mime: 'image/bmp', ext: 'bmp', why: 'Bitmap files start with "BM".' },
  { hex: '49492a00', type: 'TIFF image (little endian)', mime: 'image/tiff', ext: 'tif', why: 'II\\x2A\\x00 is the little-endian TIFF header.' },
  { hex: '4d4d002a', type: 'TIFF image (big endian)', mime: 'image/tiff', ext: 'tif', why: 'MM\\x00\\x2A is the big-endian TIFF header.' },
  { hex: '00000100', type: 'ICO icon', mime: 'image/x-icon', ext: 'ico', why: 'ICO header 00 00 01 00.' },
  { hex: '4f676753', type: 'OGG audio', mime: 'audio/ogg', ext: 'ogg', why: 'OGG page header "OggS".' },
  { hex: '664c6143', type: 'FLAC audio', mime: 'audio/flac', ext: 'flac', why: 'FLAC stream marker "fLaC".' },
  { hex: '494433', type: 'MP3 audio (ID3)', mime: 'audio/mpeg', ext: 'mp3', why: 'An ID3v2 tag header starts an MP3.' },
  { hex: '1a45dfa3', type: 'Matroska / WebM video', mime: 'video/webm', ext: 'webm', why: 'EBML header 1A 45 DF A3.' },
  { hex: '53514c69746520666f726d6174203300', type: 'SQLite database', mime: 'application/vnd.sqlite3', ext: 'sqlite', why: 'The ASCII header "SQLite format 3".' },
  { hex: '0061736d', type: 'WebAssembly module', mime: 'application/wasm', ext: 'wasm', why: 'WASM magic \\x00asm.' },
  { hex: 'cafebabe', type: 'Java class file', mime: 'application/java-vm', ext: 'class', why: 'Java class magic CA FE BA BE.' },
  { hex: '6465780a', type: 'Android DEX', mime: 'application/x-dex', ext: 'dex', why: 'DEX magic "dex\\n".' },
  { hex: '7f454c46', type: 'ELF', mime: 'application/x-elf', ext: 'elf', why: 'ELF magic.' },
  { hex: '23212f', type: 'Shell script', mime: 'text/x-shellscript', ext: 'sh', why: 'Starts with "#!" (shebang).' },
  { hex: '2d2d2d2d2d424547494e', type: 'PEM / armored key', mime: 'application/x-pem-file', ext: 'pem', why: 'Begins with "-----BEGIN".' },
  { hex: '255044462d', type: 'PDF', mime: 'application/pdf', ext: 'pdf', why: '"%PDF-".' },
  { hex: '52656365697665643a', type: 'Email message', mime: 'message/rfc822', ext: 'eml', why: 'Starts with "Received:" headers.' },
  { hex: '0a0d0d0a', type: 'PCAP capture', mime: 'application/vnd.tcpdump.pcap', ext: 'pcap', why: 'PCAP magic 0A 0D 0D 0A: packet capture, common in network forensics challenges.' },
];

const toHex = (bytes, n) => [...bytes.subarray(0, n)].map((b) => b.toString(16).padStart(2, '0')).join('');

function startsWith(bytes, hex) {
  const need = hex.match(/../g).map((h) => parseInt(h, 16));
  if (bytes.length < need.length) return false;
  return need.every((b, i) => bytes[i] === b);
}

export function sniff(bytes) {
  for (const sig of SIGS) {
    if (startsWith(bytes, sig.hex)) {
      const head = toHex(bytes, Math.min(16, bytes.length));
      return { type: sig.type, mime: sig.mime, ext: sig.ext, why: `${sig.why} First bytes: ${head}.`, confidence: 'signature' };
    }
  }
  // Container formats that carry their brand deeper in the header.
  const ascii = (from, len) => String.fromCharCode(...bytes.subarray(from, from + len));
  if (bytes.length > 12 && ascii(4, 4) === 'ftyp') {
    const brand = ascii(8, 4);
    return { type: `MP4 / ISO media (${brand})`, mime: 'video/mp4', ext: 'mp4', why: `Bytes 4-8 are "ftyp" and the brand is "${brand}", the ISO base media container used by MP4 and MOV.`, confidence: 'signature' };
  }
  if (bytes.length > 12 && ascii(0, 4) === 'RIFF') {
    const kind = ascii(8, 4);
    const map = { WAVE: ['WAV audio', 'audio/wav', 'wav'], AVI: ['AVI video', 'video/x-msvideo', 'avi'], WEBP: ['WebP image', 'image/webp', 'webp'] };
    const hit = map[kind];
    if (hit) return { type: hit[0], mime: hit[1], ext: hit[2], why: `RIFF container with type "${kind}" at byte 8.`, confidence: 'signature' };
  }
  if (bytes.length > 262 && ascii(257, 5) === 'ustar') {
    return { type: 'TAR archive', mime: 'application/x-tar', ext: 'tar', why: 'The "ustar" marker at byte 257 is the TAR header.' };
  }

  // No binary signature: decide whether this is text.
  const sample = bytes.subarray(0, 8192);
  let printable = 0;
  for (const b of sample) if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126)) printable += 1;
  const ratio = printable / Math.max(sample.length, 1);
  const head = new TextDecoder('utf-8', { fatal: false }).decode(sample).trimStart();

  if (ratio > 0.92) {
    if (/^<svg[\s>]/i.test(head)) return { type: 'SVG image', mime: 'image/svg+xml', ext: 'svg', why: 'Plain text that opens with an <svg> tag.' };
    if (/^<(!doctype|html)/i.test(head)) return { type: 'HTML page', mime: 'text/html', ext: 'html', why: 'Text starting with a doctype or <html> tag.' };
    if (/^<\?xml/i.test(head)) return { type: 'XML document', mime: 'application/xml', ext: 'xml', why: 'Text starting with an XML declaration.' };
    if (/^[[{]/.test(head)) {
      try { JSON.parse(new TextDecoder().decode(bytes)); return { type: 'JSON document', mime: 'application/json', ext: 'json', why: 'Printable text that parses as JSON.' }; } catch (e) { /* not JSON */ }
    }
    if (/^[A-Za-z0-9+/=\s]{40,}$/.test(head.slice(0, 400)) && /^[A-Za-z0-9+/=]+$/.test(head.replace(/\s/g, '').slice(0, 200))) {
      return { type: 'Base64 text', mime: 'text/plain', ext: 'txt', why: 'Printable text whose characters are all base64 alphabet: decode it to get the real file.' };
    }
    return { type: 'Plain text', mime: 'text/plain', ext: 'txt', why: `${Math.round(ratio * 100)}% of the bytes are printable ASCII/UTF-8.` };
  }
  return { type: 'Unknown binary', mime: 'application/octet-stream', ext: 'bin', why: 'No known signature matched and the bytes are not printable text. Look at the hex dump and the strings.' };
}

export function extractStrings(bytes, minLen = 4) {
  const out = [];
  let cur = '';
  const limit = Math.min(bytes.length, 4 * 1024 * 1024);
  for (let i = 0; i < limit; i += 1) {
    const b = bytes[i];
    if (b >= 32 && b <= 126) cur += String.fromCharCode(b);
    else {
      if (cur.length >= minLen) out.push(cur);
      cur = '';
      if (out.length > 4000) break;
    }
  }
  if (cur.length >= minLen) out.push(cur);
  return out;
}

export function entropy(bytes) {
  if (!bytes.length) return 0;
  const counts = new Uint32Array(256);
  const limit = Math.min(bytes.length, 1024 * 1024);
  for (let i = 0; i < limit; i += 1) counts[bytes[i]] += 1;
  let h = 0;
  for (let i = 0; i < 256; i += 1) {
    if (!counts[i]) continue;
    const p = counts[i] / limit;
    h -= p * Math.log2(p);
  }
  return h;
}

export async function sha256Hex(bytes) {
  const buf = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// Container-aware trailing-data check: the classic "secret appended after the end of the image".
function lastIndexOfSeq(bytes, seq) {
  for (let i = bytes.length - seq.length; i >= 0; i -= 1) {
    let hit = true;
    for (let j = 0; j < seq.length; j += 1) if (bytes[i + j] !== seq[j]) { hit = false; break; }
    if (hit) return i;
  }
  return -1;
}

export function trailingData(bytes) {
  const notes = [];
  if (startsWith(bytes, '89504e470d0a1a0a')) {
    const at = lastIndexOfSeq(bytes, [0x49, 0x45, 0x4e, 0x44]); // "IEND"
    if (at > 0) {
      const end = at + 8; // type + CRC
      if (end < bytes.length) notes.push(`${bytes.length - end} bytes follow the PNG IEND chunk. That is data appended after the image, not part of it: read it with the strings or hex view.`);
    }
  }
  if (startsWith(bytes, 'ffd8ff')) {
    const at = lastIndexOfSeq(bytes, [0xff, 0xd9]);
    if (at > 0 && at + 2 < bytes.length) notes.push(`${bytes.length - (at + 2)} bytes follow the JPEG end marker (FF D9). Appended data is a common stego trick.`);
  }
  if (startsWith(bytes, '47494638')) {
    const at = lastIndexOfSeq(bytes, [0x3b]); // GIF trailer
    if (at > 0 && at + 1 < bytes.length) notes.push(`${bytes.length - (at + 1)} bytes follow the GIF trailer byte. Appended data is a common stego trick.`);
  }
  return notes;
}

export async function analyse(bytes, name) {
  const info = sniff(bytes);
  const strings = extractStrings(bytes);
  const flags = findFlags(strings.join('\n'));
  return {
    name,
    size: bytes.length,
    info,
    md5: md5Hex(bytes),
    sha256: await sha256Hex(bytes),
    entropy: entropy(bytes),
    strings,
    flags,
    notes: trailingData(bytes),
    headHex: hexDump(bytes.subarray(0, 128)),
  };
}

export function hexDump(bytes) {
  const lines = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const chunk = bytes.subarray(off, off + 16);
    const hex = [...chunk].map((b) => b.toString(16).padStart(2, '0')).join(' ').padEnd(47, ' ');
    const ascii = [...chunk].map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.')).join('');
    lines.push(`${off.toString(16).padStart(8, '0')}  ${hex}  ${ascii}`);
  }
  return lines.join('\n');
}
