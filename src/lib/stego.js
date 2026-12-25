// LSB steganography on PNG pixel data (RGB channels only, so alpha edits do not break it).
const MAGIC = [0x43, 0x54, 0x46, 0x4b, 0x31]; // "CTFK1"
export const MAGIC_TEXT = 'CTFK1';

export function capacityBytes(width, height) {
  return Math.floor((width * height * 3) / 8);
}

export function buildPayload(bytes, filename) {
  const nameBytes = filename ? new TextEncoder().encode(filename) : null;
  if (nameBytes && nameBytes.length > 200) throw new Error('Filename too long');
  const headerLen = 10 + (nameBytes ? 1 + nameBytes.length : 0);
  const out = new Uint8Array(headerLen + bytes.length);
  out.set(MAGIC, 0);
  out[5] = nameBytes ? 1 : 0;
  new DataView(out.buffer).setUint32(6, bytes.length, false);
  let p = 10;
  if (nameBytes) {
    out[p] = nameBytes.length;
    p += 1;
    out.set(nameBytes, p);
    p += nameBytes.length;
  }
  out.set(bytes, p);
  return out;
}

function writeBits(target, payload) {
  const maxBit = Math.floor(target.data.length / 4) * 3;
  const total = payload.length * 8;
  let written = 0;
  for (let bit = 0; bit < total && bit < maxBit; bit += 1) {
    const idx = Math.floor(bit / 3) * 4 + (bit % 3);
    const byteIndex = bit >> 3;
    const bitInByte = 7 - (bit & 7);
    const b = (payload[byteIndex] >> bitInByte) & 1;
    target.data[idx] = (target.data[idx] & 0xfe) | b;
    written += 1;
  }
  return written / 8;
}

// Bit n lives in channel (n % 3) of pixel floor(n / 3); alpha is never touched.
function readBits(source, count, startBit = 0) {
  const out = new Uint8Array(count);
  const maxBit = Math.floor(source.data.length / 4) * 3;
  const total = count * 8;
  for (let k = 0; k < total; k += 1) {
    const bit = startBit + k;
    if (bit >= maxBit) break;
    const idx = Math.floor(bit / 3) * 4 + (bit % 3);
    const byteIndex = k >> 3;
    const bitInByte = 7 - (k & 7);
    out[byteIndex] |= (source.data[idx] & 1) << bitInByte;
  }
  return { bytes: out, consumed: total / 8 };
}

export function embed(imageData, payload) {
  const copy = new Uint8ClampedArray(imageData.data);
  // Browsers want a real ImageData; Node (for the tests) is happy with the same shape.
  const clone = typeof ImageData === 'undefined'
    ? { data: copy, width: imageData.width, height: imageData.height }
    : new ImageData(copy, imageData.width, imageData.height);
  const written = writeBits(clone, payload);
  return { imageData: clone, written };
}

export function extract(imageData) {
  const cap = capacityBytes(imageData.width, imageData.height);
  const header = readBits(imageData, 10);
  const magicOk = MAGIC.every((b, i) => header.bytes[i] === b);
  if (!magicOk) {
    const preview = readBits(imageData, Math.min(cap, 64));
    return { found: false, preview: preview.bytes, capacity: cap };
  }
  const isFile = header.bytes[5] === 1;
  const length = new DataView(header.bytes.buffer).getUint32(6, false);
  if (length > cap) {
    return { found: false, error: `Header claims ${length} bytes but the image only holds ${cap}.`, capacity: cap };
  }
  let offsetBits = 80;
  let filename = null;
  if (isFile) {
    const nameLen = readBits(imageData, 1, offsetBits).bytes[0];
    offsetBits += 8;
    filename = new TextDecoder().decode(readBits(imageData, nameLen, offsetBits).bytes);
    offsetBits += nameLen * 8;
  }
  const payload = readBits(imageData, length, offsetBits).bytes;
  return { found: true, isFile, filename, bytes: payload, capacity: cap };
}
