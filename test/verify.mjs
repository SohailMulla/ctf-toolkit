// Node-side checks of the toolkit's logic. Run with: node test/verify.mjs
import { createHash } from 'node:crypto';
import { CODECS, caesarShift, detectEncoding } from '../src/lib/codec.js';
import { md5Hex } from '../src/lib/md5.js';
import { identifyHash, hashHex } from '../src/lib/hashes.js';
import { xorBrute, xorBytes, parseXorInput } from '../src/lib/xor.js';
import { embed, extract, buildPayload, capacityBytes } from '../src/lib/stego.js';
import { sniff, extractStrings, entropy, trailingData } from '../src/lib/fileinfo.js';

let pass = 0;
let fail = 0;
const ok = (name, cond, extra = '') => {
  if (cond) { pass += 1; console.log(`  ok   ${name}`); }
  else { fail += 1; console.log(`  FAIL ${name} ${extra}`); }
};
const eq = (name, a, b) => ok(name, a === b, `\n       got: ${JSON.stringify(a)}\n       want: ${JSON.stringify(b)}`);

console.log('\nCodecs');
const b64 = CODECS.base64;
eq('base64 encode', b64.encode('flag{hello_world}'), 'ZmxhZ3toZWxsb193b3JsZH0=');
eq('base64 decode', b64.decode('ZmxhZ3toZWxsb193b3JsZH0='), 'flag{hello_world}');
eq('base64 roundtrip utf8', b64.decode(b64.encode('héllo — ✓')), 'héllo — ✓');
eq('base64 urlsafe decode', b64.decode('ZmxhZ3t1cmxfc2FmZX0'), 'flag{url_safe}');
ok('base64 rejects bad length', (() => { try { b64.decode('abcde'); return false; } catch (e) { return true; } })());
eq('hex encode', CODECS.hex.encode('AB'), '4142');
eq('hex decode', CODECS.hex.decode('66 6c 61 67'), 'flag');
eq('hex decode 0x prefix', CODECS.hex.decode('0x666c6167'), 'flag');
eq('binary encode', CODECS.binary.encode('A'), '01000001');
eq('binary decode', CODECS.binary.decode('01000110 01001100 01000001 01000111'), 'FLAG');
eq('url encode', CODECS.url.encode('a b&c=d'), 'a%20b%26c%3Dd');
eq('url decode', CODECS.url.decode('flag%7Bok%7D'), 'flag{ok}');
eq('url decode plus', CODECS.url.decode('a+b'), 'a b');
eq('rot13', CODECS.rot13.encode('Synt{ebg13}'), 'Flag{rot13}');
eq('rot13 is its own inverse', CODECS.rot13.decode(CODECS.rot13.encode('hello world')), 'hello world');
eq('atbash', CODECS.atbash.encode('uozt{zhszy}'), 'flag{ashab}');
eq('morse encode', CODECS.morse.encode('sos'), '... --- ...');
eq('morse decode', CODECS.morse.decode('... --- ... / .... . .-.. .--.'), 'sos help');
eq('morse roundtrip', CODECS.morse.decode(CODECS.morse.encode('flag here')), 'flag here');
eq('caesar shift -3', caesarShift('Khoor Zruog', -3), 'Hello World');
eq('caesar shift +3', caesarShift('abc', 3), 'def');
eq('detect base64', detectEncoding('ZmxhZ3t0ZXN0fQ=='), 'base64');
eq('detect hex', detectEncoding('666c6167'), 'hex');
eq('detect morse', detectEncoding('.... . .-.. .-.. ---'), 'morse');
eq('detect url', detectEncoding('flag%7Bx%7D'), 'url');

console.log('\nMD5 / hashes');
eq('md5 empty', md5Hex(''), 'd41d8cd98f00b204e9800998ecf8427e');
eq('md5 abc', md5Hex('abc'), '900150983cd24fb0d6963f7d28e17f72');
eq('md5 long', md5Hex('a'.repeat(200)), createHash('md5').update('a'.repeat(200)).digest('hex'));
eq('md5 flag', md5Hex('flag{md5}'), createHash('md5').update('flag{md5}').digest('hex'));
eq('sha1 via subtle', await hashHex('sha1', 'abc'), 'a9993e364706816aba3e25717850c26c9cd0d89d');
eq('sha256 via subtle', await hashHex('sha256', 'abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
const id32 = identifyHash('5f4dcc3b5aa765d61d8327deb882cf99');
eq('identify 32 hex', id32.candidates[0].name, 'MD5');
ok('identify 32 hex explains', /128 bits/.test(id32.candidates[0].why));
eq('identify 40 hex', identifyHash('a9993e364706816aba3e25717850c26c9cd0d89d').candidates[0].name, 'SHA-1');
eq('identify 64 hex', identifyHash('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad').candidates[0].name, 'SHA-256');
eq('identify bcrypt', identifyHash('$2b$12$KIXQhH0hVY9k1oQ2u3nJzO9yW3r1cQ5GZ0h8m2S6yq4w7Vb1nF3Lm').candidates[0].name, 'bcrypt');
eq('identify sha512crypt', identifyHash('$6$rounds=5000$abc$def').candidates[0].name, 'SHA-512 crypt');
eq('identify base64 md5', identifyHash('XrY7u+Ae7tCTyyK7j1rNww==').candidates[0].name, 'MD5 (base64)');
eq('identify labelled', identifyHash('sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad').candidates[0].name, 'SHA-256');

console.log('\nXOR');
const plain = 'The flag is flag{xor_key_42}';
const enc = xorBytes(new TextEncoder().encode(plain), 0x42);
const hex = [...enc].map((b) => b.toString(16).padStart(2, '0')).join('');
const parsed = parseXorInput(hex);
ok('hex input detected', parsed.wasHex);
const rows = xorBrute(parsed.bytes);
eq('xor top key', rows[0].key, 0x42);
eq('xor top text', rows[0].text, plain);
ok('xor ranking separates junk', rows[0].score - rows[1].score > 10, `${rows[0].score} vs ${rows[1].score}`);

console.log('\nSteganography');
const W = 64; const H = 64;
const data = new Uint8ClampedArray(W * H * 4);
for (let i = 0; i < data.length; i += 1) data[i] = (i * 37) % 256;
const img = { data, width: W, height: H };
ok('capacity', capacityBytes(W, H) === Math.floor((W * H * 3) / 8));
const secret = 'flag{hidden_in_lsb}';
const payload = buildPayload(new TextEncoder().encode(secret));
ok('payload fits', payload.length < capacityBytes(W, H));
const embedded = embed(img, payload).imageData;
const back = extract(embedded);
ok('magic found', back.found);
eq('extracted text', new TextDecoder().decode(back.bytes), secret);
const bytesChanged = [...data].filter((v, i) => v !== embedded.data[i]).length;
ok('only LSBs changed', bytesChanged > 0 && [...data].every((v, i) => (v & 0xfe) === (embedded.data[i] & 0xfe)));
const empty = extract(img);
ok('clean image reports nothing', !empty.found);
const filePayload = buildPayload(new Uint8Array([1, 2, 3, 4]), 'proof.bin');
const fileBack = extract(embed(img, filePayload).imageData);
ok('file payload roundtrip', fileBack.found && fileBack.isFile && fileBack.filename === 'proof.bin' && fileBack.bytes.length === 4);

console.log('\nFile analysis');
const pngHead = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13]);
eq('sniff png', sniff(pngHead).type, 'PNG image');
eq('sniff zip', sniff(new Uint8Array([0x50, 0x4b, 0x03, 0x04, 1, 2])).type, 'ZIP archive');
eq('sniff pdf', sniff(new TextEncoder().encode('%PDF-1.7\n...')).type, 'PDF document');
eq('sniff elf', sniff(new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 2, 1])).type, 'ELF executable');
eq('sniff json', sniff(new TextEncoder().encode('{"a":1}')).type, 'JSON document');
eq('sniff text', sniff(new TextEncoder().encode('hello there')).type, 'Plain text');
const strs = extractStrings(new TextEncoder().encode('xxflag{in_strings}yy'));
ok('strings found', strs.includes('xxflag{in_strings}yy'));
ok('entropy of text is low', entropy(new TextEncoder().encode('aaaaaaaaaaaaaaaa')) < 1);
const realPng = new Uint8Array([...pngHead, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]);
const appended = new Uint8Array([...realPng, ...new TextEncoder().encode('flag{after_iend}')]);
ok('trailing data note', trailingData(appended).length > 0);

console.log(`\n${pass} passed, ${fail} failed\n`);
process.exit(fail ? 1 : 0);
