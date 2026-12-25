// Browser end-to-end checks against a real build. Run: node test/e2e.mjs [baseUrl]
import { chromium } from 'playwright';
import { spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';

const base = process.argv[2] || 'http://localhost:4173/ctf-toolkit/';
const live = !base.includes('localhost');
const tag = live ? 'live' : 'local';
let server;
if (!live) {
  server = spawn('npx', ['vite', 'preview', '--port', '4173', '--strictPort'], { stdio: 'ignore' });
  await new Promise((r) => setTimeout(r, 2500));
}

mkdirSync('/workspace/shots', { recursive: true });
let pass = 0;
let fail = 0;
const ok = (name, cond, extra = '') => {
  if (cond) { pass += 1; console.log(`  ok   ${name}`); }
  else { fail += 1; console.log(`  FAIL ${name} ${extra}`); }
};

const browser = await chromium.launch({ channel: 'chrome' });
const page = await browser.newPage({ viewport: { width: 1440, height: 950 } });
const errors = [];
page.on('pageerror', (e) => errors.push(String(e)));
page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });

const goto = async (hash = '') => {
  await page.goto(base + hash, { waitUntil: 'networkidle' });
};

console.log(`\nE2E against ${base}`);

await goto();
ok('page loads', (await page.title()).includes('CTF Toolkit'));
ok('hero renders', (await page.locator('h1').innerText()).toLowerCase().includes('seven tools'));
await page.screenshot({ path: `/workspace/shots/${tag}-01-codec.png` });

// 01 codec
await page.fill('#codec-in', 'ZmxhZ3t0ZXN0X2NvZGVjfQ==');
await page.waitForTimeout(250);
let out = await page.locator('pre.out').first().innerText();
ok('codec decodes base64', out.trim() === 'flag{test_codec}', out);
await page.getByRole('button', { name: 'Encode', exact: true }).click();
await page.fill('#codec-in', 'hello');
await page.waitForTimeout(250);
out = await page.locator('pre.out').first().innerText();
ok('codec encodes base64', out.trim() === 'aGVsbG8=', out);
await page.getByRole('button', { name: 'Morse', exact: true }).click();
await page.getByRole('button', { name: 'Decode', exact: true }).click();
await page.fill('#codec-in', '.... . .-.. .-.. --- / .-- --- .-. .-.. -..');
await page.waitForTimeout(250);
out = await page.locator('pre.out').first().innerText();
ok('codec decodes morse', out.trim() === 'hello world', out);

// 02 caesar
await goto('#caesar');
await page.fill('#caesar-in', 'Wkh iodj lv klgghq lq wkh slahov');
await page.waitForTimeout(300);
const bestRow = await page.locator('.row-item.best').first().innerText();
ok('caesar finds plaintext at shift 3', bestRow.includes('The flag is hidden in the pixels'), bestRow);
const rowCount = await page.locator('.rows .row-item').count();
ok('caesar shows all 26 shifts', rowCount === 26, String(rowCount));
await page.screenshot({ path: `/workspace/shots/${tag}-02-caesar.png` });

// 03 hash id
await goto('#hash-id');
await page.fill('#hash-in', '5f4dcc3b5aa765d61d8327deb882cf99');
await page.waitForTimeout(250);
let verdict = await page.locator('.rows').first().innerText();
ok('hash id names MD5', verdict.includes('MD5') && verdict.includes('128 bits'), verdict.slice(0, 120));
await page.fill('#hash-in', '$2b$12$KIXQhH0hVY9k1oQ2u3nJzO9yW3r1cQ5GZ0h8m2S6yq4w7Vb1nF3Lm');
await page.waitForTimeout(250);
verdict = await page.locator('.rows').first().innerText();
ok('hash id names bcrypt', verdict.toLowerCase().includes('bcrypt'), verdict.slice(0, 120));

// 04 hash calculator
await goto('#hash-calc');
await page.fill('#hash-text', 'abc');
await page.waitForTimeout(400);
const digests = await page.locator('.rows').first().innerText();
ok('hash calc md5 of abc', digests.includes('900150983cd24fb0d6963f7d28e17f72'), digests.slice(0, 120));
ok('hash calc sha256 of abc', digests.includes('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'));

// 05 stego: hide then extract
await goto('#stego');
await page.setInputFiles('input[type=file]', '/tmp/carrier.png');
await page.waitForTimeout(600);
await page.fill('#stego-msg', 'flag{hidden_in_the_low_bits}');
await page.getByRole('button', { name: 'Hide it' }).click();
await page.waitForTimeout(900);
const resultPanel = await page.locator('.panel', { hasText: 'Self-check' }).innerText();
ok('stego reports a verified roundtrip', resultPanel.includes('extracted back correctly'), resultPanel.slice(0, 160));
await page.screenshot({ path: `/workspace/shots/${tag}-05-stego.png` });
const dl = page.waitForEvent('download');
await page.getByRole('link', { name: 'Download PNG' }).click();
const download = await dl;
await download.saveAs('/tmp/stego-out.png');
ok('stego output downloads', true);
await page.getByRole('button', { name: 'Extract', exact: true }).click();
await page.setInputFiles('input[type=file]', '/tmp/stego-out.png');
await page.waitForTimeout(900);
const extracted = await page.locator('pre.out').first().innerText();
ok('stego extracts the message from the downloaded file', extracted.trim() === 'flag{hidden_in_the_low_bits}', extracted);

// 06 file analyser
await goto('#file');
await page.setInputFiles('input[type=file]', '/tmp/appended.png');
await page.waitForTimeout(900);
const typeText = await page.locator('.stat dd.big').first().innerText();
ok('analyser detects PNG by signature', typeText === 'PNG image', typeText);
const panelText = await page.locator('main.stage').innerText();
ok('analyser flags appended data', /bytes follow the PNG IEND chunk/.test(panelText));
ok('analyser finds the appended flag', panelText.includes('flag{appended_after_iend}'));
await page.getByRole('button', { name: 'Show hex dump' }).click();
await page.waitForTimeout(200);
const dump = await page.locator('pre.out').last().innerText();
ok('hex dump shows PNG signature', dump.startsWith('00000000  89 50 4e 47 0d 0a 1a 0a'), dump.slice(0, 60));
await page.screenshot({ path: `/workspace/shots/${tag}-06-file.png`, fullPage: true });

// 07 xor
await goto('#xor');
const plain = 'The flag is flag{xor_key_42}';
const hex = [...new TextEncoder().encode(plain)].map((b) => (b ^ 0x42).toString(16).padStart(2, '0')).join('');
await page.fill('#xor-in', hex);
await page.getByRole('button', { name: 'Run all 256 keys' }).click();
await page.waitForTimeout(600);
const top = await page.locator('.row-item.best').first().innerText();
ok('xor recovers the plaintext with key 0x42', top.includes(plain) && top.includes('0x42'), top.slice(0, 140));
await page.screenshot({ path: `/workspace/shots/${tag}-07-xor.png` });

// mobile
const mobile = await browser.newPage({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true });
await mobile.goto(base, { waitUntil: 'networkidle' });
await mobile.screenshot({ path: `/workspace/shots/${tag}-mobile-codec.png` });
await mobile.goto(`${base}#caesar`, { waitUntil: 'networkidle' });
await mobile.fill('#caesar-in', 'Wkh iodj lv klgghq');
await mobile.waitForTimeout(400);
await mobile.screenshot({ path: `/workspace/shots/${tag}-mobile-caesar.png` });
const overflow = await mobile.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
ok('no horizontal overflow at 390px', overflow <= 0, `overflow ${overflow}px`);
await mobile.goto(`${base}#file`, { waitUntil: 'networkidle' });
await mobile.setInputFiles('input[type=file]', '/tmp/appended.png');
await mobile.waitForTimeout(900);
await mobile.screenshot({ path: `/workspace/shots/${tag}-mobile-file.png`, fullPage: true });
await mobile.goto(`${base}#stego`, { waitUntil: 'networkidle' });
await mobile.screenshot({ path: `/workspace/shots/${tag}-mobile-stego.png` });

ok('no console errors', errors.length === 0, errors.slice(0, 3).join(' | '));

await browser.close();
if (server) server.kill();
console.log(`\n${pass} passed, ${fail} failed\n`);
process.exit(fail ? 1 : 0);
