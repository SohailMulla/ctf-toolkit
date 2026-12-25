# CTF Toolkit

A browser-only field kit for capture-the-flag: the checks you run in the first ten minutes of a challenge, before you know what it is.

**Live:** https://sohailmulla.github.io/ctf-toolkit/

Everything runs in the tab. There is no backend, no build-time API key, no upload and no network call after the page loads: your strings, hashes and files stay on the device. That matters in a CTF, where the "file" you were handed could be anything.

![The toolkit on desktop](docs/desktop.png)

## The tools

| # | Tool | What it does | Where a CTF uses it |
|---|------|--------------|---------------------|
| 01 | **Codec** | Base64, hex, binary, URL, ROT13, Atbash and Morse, in both directions, with UTF-8 handled properly. | Most beginner challenges hand you the flag wrapped in one of these. Decode instead of guessing. |
| 02 | **Caesar shifts** | Applies all 26 rotations at once and ranks each result by how English-like it looks (letter frequency, common words, flag patterns). | A string with the right word lengths and the wrong letters is usually a rotation. The readable row is the plaintext. |
| 03 | **Hash identifier** | Reads length, character set and prefix, then names the algorithms that fit, with a reason per guess: `$2b$` → bcrypt, 32 hex → MD5/NTLM/MD4, base64 → the digest size it decodes to. | You get 32 hex characters and nothing else. Knowing it is MD5 rather than SHA-256 decides the next step. |
| 04 | **Hash calculator** | MD5, SHA-1 and SHA-256 of any text or file, computed locally. | Forensics challenges publish a file and a hash: check they match, or fingerprint a file before digging in. |
| 05 | **PNG steganography** | Hides text or a file in the lowest bit of each RGB channel (3 bits per pixel) and extracts it back. Capacity is shown before you commit. | Image challenges hide the flag in the pixel data. Hide something yourself first and run the extractor on it to see the attack from the other side. |
| 06 | **File analyser** | Real type from magic bytes (not the extension), MIME, size, MD5/SHA-256, Shannon entropy, printable strings, hex dump, appended-data detection, and flag-shaped strings. | A file with the wrong extension is the classic opening move. This says what it really is and what text is buried in it. |
| 07 | **XOR brute force** | Tries all 256 single-byte keys and ranks the 256 outputs by English-likeness. Hex input is detected automatically. | Single-byte XOR is the most common weak crypto in beginner rounds. The readable line at the top is the plaintext and the key is next to it. |

## Worked examples

Each of these is a real round trip through the live site.

**Codec.** Decode `ZmxhZ3t0ZXN0X2NvZGVjfQ==` as Base64 → `flag{test_codec}`. Switch to Encode, type `hello` → `aGVsbG8=`. The tool also flags what an input looks like ("This looks like Base64") and offers to switch to it.

**Caesar.** Paste `Wkh iodj lv klgghq lq wkh slahov` → the top-ranked row is shift 23 (`−3`): `The flag is hidden in the pixels`, scored 97/100. All 26 rows stay on screen so you can read them yourself if the scoring is wrong.

**Hash identifier.** Paste `5f4dcc3b5aa765d61d8327deb882cf99` → "32 hex characters = 128 bits, exactly the 128-bit digest", candidates MD5 (likely), NTLM and MD4 (possible), plus a note that Windows/AD challenges mean NTLM. Paste a `$2b$12$…` string → bcrypt, certain from the format.

**Hash calculator.** Type `abc` → MD5 `900150983cd24fb0d6963f7d28e17f72`, SHA-1 `a9993e364706816aba3e25717850c26c9cd0d89d`, SHA-256 `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.

**Steganography.** Drop a 420×300 PNG (holds 46.1 KB), type `flag{hidden_in_the_low_bits}`, press **Hide it**. The page reads the payload back out of its own output before offering the download, and reports "extracted back correctly". Download the PNG, switch to **Extract**, drop it in → the same message comes back.

**File analyser.** Drop a PNG with `flag{appended_after_iend}` glued onto the end → "PNG image" from the signature, entropy 7.93 bits/byte, "25 bytes follow the PNG IEND chunk", and the flag shown under flag-shaped strings.

**XOR brute force.** Take `The flag is flag{xor_key_42}`, XOR every byte with `0x42`, paste the hex → the top row is key `0x42`, score 94, and the plaintext. The flag is also lifted into its own highlighted chip.

## Run it locally

```bash
npm install
npm run dev        # http://localhost:5173/ctf-toolkit/
npm run build      # static build in dist/
npm run preview    # serve the build
```

## Tests

```bash
node test/verify.mjs        # 59 checks of the logic: codecs, MD5 vs node:crypto, hash identification, XOR, LSB round trips, file sniffing
node test/e2e.mjs           # 21 browser checks against a real build, including a hide → download → extract round trip
```

`test/e2e.mjs` needs Chrome and Playwright; it starts `vite preview` itself. Pass a URL to run the same checks against the deployed site:

```bash
node test/e2e.mjs https://sohailmulla.github.io/ctf-toolkit/
```

## Deploying

The site is published from the `gh-pages` branch, which holds the built files only.

```bash
npm run build
npx gh-pages -d dist      # pushes dist/ to the gh-pages branch
```

Vite's `base` is set to `/ctf-toolkit/` to match the project page URL. If you fork this to a repo with a different name, change `base` in `vite.config.js` to match, or the CSS, JS and fonts will 404.

## What this does not do

- **No hash cracking.** A dictionary attack needs a wordlist and belongs in `hashcat` or `john` on a real machine; this kit identifies and computes hashes, it does not attack them.
- **The LSB extractor reads its own format.** It looks for a `CTFK1` header, so it round-trips what this page writes. A challenge using another scheme, another channel order, or appended data after `IEND` needs the file analyser and a hex editor.
- **No PCAP, archive, audio or QR analysis.** A dropped PCAP is identified by signature and its strings are listed, nothing more.
- **Strings and entropy read at most the first 4 MB** of a file, so a huge binary will not lock the tab.

## Built with

React 18, Vite 5, hand-written CSS, self-hosted Anton / Inter / JetBrains Mono. MD5 is implemented in plain JS because Web Crypto does not ship it; SHA-1 and SHA-256 use `crypto.subtle`. Steganography works on `ImageData` from a canvas, so nothing is decoded on a server.
