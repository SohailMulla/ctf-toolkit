import { useEffect, useState } from 'react';
import { hashHex, identifyHash } from '../lib/hashes.js';
import { md5Hex } from '../lib/md5.js';
import { ToolHead, Panel, CopyBtn, Drop, bytesLabel } from '../components/ui.jsx';

export default function HashCalc() {
  const [text, setText] = useState('');
  const [file, setFile] = useState(null);
  const [digests, setDigests] = useState(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let alive = true;
    const run = async () => {
      if (!text && !file) { setDigests(null); return; }
      setBusy(true);
      try {
        if (file) {
          const bytes = new Uint8Array(await file.arrayBuffer());
          const out = { bytes: bytes.length, md5: md5Hex(bytes), sha1: await hashHex('sha1', bytes), sha256: await hashHex('sha256', bytes), source: file.name };
          if (alive) setDigests(out);
        } else {
          const out = { bytes: new TextEncoder().encode(text).length, md5: md5Hex(text), sha1: await hashHex('sha1', text), sha256: await hashHex('sha256', text), source: 'typed text' };
          if (alive) setDigests(out);
        }
      } finally {
        if (alive) setBusy(false);
      }
    };
    const t = setTimeout(run, 120);
    return () => { alive = false; clearTimeout(t); };
  }, [text, file]);

  const guess = text.trim().length > 40 ? identifyHash(text) : null;

  return (
    <>
      <ToolHead
        index="04"
        category="Hashes"
        title="Hash calculator"
        what="Computes the MD5, SHA-1 and SHA-256 digest of any text or file, in the browser, with no upload."
        ctf="Forensics challenges publish a file and a hash: check they match, compare two files, or fingerprint something before you dig into it."
      />

      <Panel title="Input" hint={file ? file.name : 'text or file'}>
        <div className="field">
          <label htmlFor="hash-text">Text</label>
          <textarea
            id="hash-text"
            value={text}
            onChange={(e) => { setText(e.target.value); setFile(null); }}
            placeholder="Type or paste text to hash"
            spellCheck={false}
            rows={4}
          />
        </div>
        <Drop onFile={(f) => { setFile(f); setText(''); }} title="Or drop a file" sub="any type · hashed locally" />
      </Panel>

      {digests ? (
        <Panel title="Digests" hint={`${digests.source} · ${bytesLabel(digests.bytes)}`}>
          <div className="rows">
            {[['MD5', digests.md5], ['SHA-1', digests.sha1], ['SHA-256', digests.sha256]].map(([label, value]) => (
              <div key={label} className="row-item" style={{ gridTemplateColumns: '76px 1fr 34px' }}>
                <span className="key">{label}</span>
                <span className="text">{value}</span>
                <CopyBtn value={value} label="copy" />
              </div>
            ))}
          </div>
          {busy ? <p className="small dim mt">Hashing…</p> : null}
          {guess && guess.candidates.length ? (
            <p className="small dim mt">
              The text you typed is itself shaped like a {guess.candidates[0].name} digest. Open the identifier to see why.
            </p>
          ) : null}
        </Panel>
      ) : null}
    </>
  );
}
