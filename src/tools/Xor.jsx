import { useMemo, useState } from 'react';
import { xorBrute, parseXorInput } from '../lib/xor.js';
import { findFlags } from '../lib/english.js';
import { ToolHead, Panel, CopyBtn, Err, FlagHits } from '../components/ui.jsx';

export default function Xor() {
  const [input, setInput] = useState('');
  const [showAll, setShowAll] = useState(false);
  const [ran, setRan] = useState(false);

  const parsed = useMemo(() => (input.trim() ? parseXorInput(input) : null), [input]);
  const rows = useMemo(() => (ran && parsed ? xorBrute(parsed.bytes) : []), [ran, parsed]);
  const flags = useMemo(() => {
    const all = rows.slice(0, 8).map((r) => r.text).join('\n');
    return findFlags(all);
  }, [rows]);
  const visible = showAll ? rows : rows.slice(0, 8);

  return (
    <>
      <ToolHead
        index="07"
        category="Crypto"
        title="XOR brute force"
        what="XORs the input with every single-byte key from 0x00 to 0xff and ranks the 256 results by how much each one reads like English."
        ctf="Single-byte XOR is the most common weak encryption in beginner crypto rounds. The readable line at the top is the plaintext, and the key sits next to it."
      />

      <Panel title="Ciphertext" hint={parsed ? `${parsed.bytes.length} bytes · read as ${parsed.wasHex ? 'hex' : 'text'}` : 'hex or plain text'}>
        <div className="field">
          <label htmlFor="xor-in">Input</label>
          <textarea
            id="xor-in"
            value={input}
            onChange={(e) => { setInput(e.target.value); setRan(false); }}
            placeholder="Paste hex (e.g. 1610101a2b) or raw text"
            spellCheck={false}
            rows={4}
          />
        </div>
        <div className="row">
          <button type="button" className="btn btn-primary" disabled={!parsed} onClick={() => setRan(true)}>Run all 256 keys</button>
          {rows.length ? (
            <button type="button" className="btn btn-sm" onClick={() => setShowAll((v) => !v)} aria-pressed={showAll}>
              {showAll ? 'Show top 8' : 'Show all 256'}
            </button>
          ) : null}
          <span className="small dim">Hex is detected automatically; anything else is treated as text.</span>
        </div>
        <Err>{input.trim() && parsed && parsed.bytes.length === 0 ? 'No bytes to work with.' : null}</Err>
      </Panel>

      {rows.length ? (
        <Panel title="Ranked results" hint={`key ${rows[0].keyHex} scores ${rows[0].score}`}>
          <div className="rows">
            {visible.map((r, i) => (
              <div key={r.key} className={`row-item ${i === 0 ? 'best' : ''}`}>
                <span className="key">{r.keyHex}{r.keyChar ? ` ${r.keyChar}` : ''}</span>
                <span>
                  <span className="text">{r.text}</span>
                  <span className="bar"><span style={{ width: `${Math.max(2, r.score)}%` }} /></span>
                </span>
                <span className="score">{r.score}</span>
                <CopyBtn value={r.text} label="copy" />
              </div>
            ))}
          </div>
          <FlagHits flags={flags} />
          <p className="small dim mt">Score is English-likeness. A non-printable result is capped low, which is why the top rows are readable.</p>
        </Panel>
      ) : null}
    </>
  );
}
