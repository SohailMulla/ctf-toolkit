import { useMemo, useState } from 'react';
import { identifyHash } from '../lib/hashes.js';
import { ToolHead, Panel, CopyBtn } from '../components/ui.jsx';

const EXAMPLES = [
  { label: '32 hex', value: '5f4dcc3b5aa765d61d8327deb882cf99' },
  { label: '40 hex', value: '5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8' },
  { label: 'bcrypt', value: '$2b$12$KIXQhH0hVY9k1oQ2u3nJzO9yW3r1cQ5GZ0h8m2S6yq4w7Vb1nF3Lm' },
];

const CONF = { strong: 'certain from the format', likely: 'likely', possible: 'possible' };

export default function HashId() {
  const [input, setInput] = useState('');
  const result = useMemo(() => identifyHash(input), [input]);

  return (
    <>
      <ToolHead
        index="03"
        category="Hashes"
        title="Hash identifier"
        what="Reads the length, character set and any prefix of a digest and names the algorithms that fit, with the reason for each guess."
        ctf="You get a 32-character hex string and nothing else. Knowing it is MD5 rather than SHA-256 decides which tool to run next."
      />

      <Panel title="Digest" hint="paste a hash">
        <div className="field">
          <label htmlFor="hash-in">Hash string</label>
          <input
            id="hash-in"
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="e.g. 5f4dcc3b5aa765d61d8327deb882cf99"
            spellCheck={false}
            autoComplete="off"
          />
        </div>
        <div className="row">
          <span className="small dim">Try one:</span>
          {EXAMPLES.map((ex) => (
            <button key={ex.label} type="button" className="btn btn-sm" onClick={() => setInput(ex.value)}>{ex.label}</button>
          ))}
        </div>
      </Panel>

      {input.trim() ? (
        <Panel title="Verdict" hint={`${result.normalized.length} characters`}>
          {result.candidates.length ? (
            <div className="rows">
              {result.candidates.map((c, i) => (
                <div key={`${c.name}-${i}`} className={`row-item ${i === 0 ? 'best' : ''}`} style={{ gridTemplateColumns: '1fr 96px' }}>
                  <span>
                    <strong style={{ color: 'var(--ink)', fontWeight: 500 }}>{c.name}</strong>
                    <span className="text dim" style={{ display: 'block', fontSize: 11.5, marginTop: 2 }}>{c.why}</span>
                  </span>
                  <span className="score">{CONF[c.confidence] || c.confidence}</span>
                </div>
              ))}
            </div>
          ) : (
            <p className="small dim">No standard hash format matches this string. See the notes below.</p>
          )}

          {result.notes.length ? (
            <div className="mt">
              {result.notes.map((n) => <p key={n} className="small dim" style={{ margin: '6px 0' }}>{n}</p>)}
            </div>
          ) : null}

          <div className="row mt">
            <CopyBtn value={result.normalized} label="copy cleaned hash" />
            {result.candidates[0] ? (
              <a className="btn btn-sm" href={`#hash-crack`} style={{ display: 'inline-flex', alignItems: 'center' }}>
                Crack it as {result.candidates[0].name.split(' ')[0]}
              </a>
            ) : null}
          </div>
        </Panel>
      ) : null}

      <Panel title="How the guess works">
        <ul className="small dim" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.8 }}>
          <li>Length in characters gives the digest size: 32 hex = 128 bits = MD5, 40 hex = 160 bits = SHA-1, 64 hex = 256 bits = SHA-256.</li>
          <li>Prefixes are decisive: <span className="mono">$2b$</span> is bcrypt, <span className="mono">$6$</span> is SHA-512 crypt, <span className="mono">*</span> plus 40 hex is MySQL.</li>
          <li>Base64 hashes have no prefix, so they are identified by decoding to the right byte count.</li>
          <li>Length alone cannot separate MD5 from NTLM or MD4. That is what the reason column is for.</li>
        </ul>
      </Panel>
    </>
  );
}
