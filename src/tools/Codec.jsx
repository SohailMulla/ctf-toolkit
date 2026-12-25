import { useMemo, useState } from 'react';
import { CODECS, detectEncoding } from '../lib/codec.js';
import { ToolHead, Panel, Out, Err, CopyBtn } from '../components/ui.jsx';

const ORDER = ['base64', 'hex', 'binary', 'url', 'rot13', 'atbash', 'morse'];
const LABELS = {
  base64: 'Base64', hex: 'Hex', binary: 'Binary', url: 'URL', rot13: 'ROT13', atbash: 'Atbash', morse: 'Morse',
};

export default function Codec() {
  const [codec, setCodec] = useState('base64');
  const [dir, setDir] = useState('decode');
  const [input, setInput] = useState('');

  const spec = CODECS[codec];
  const { value, error } = useMemo(() => {
    if (!input.trim()) return { value: '', error: null };
    try { return { value: spec[dir](input), error: null }; }
    catch (e) { return { value: '', error: e.message }; }
  }, [input, codec, dir, spec]);

  const hint = useMemo(() => (dir === 'decode' ? detectEncoding(input) : null), [input, dir]);
  const hintUseful = hint && hint !== codec && CODECS[hint];

  return (
    <>
      <ToolHead
        index="01"
        category="Encoding"
        title="Codec"
        what="Converts text between the seven encodings that show up in almost every beginner challenge: Base64, hex, binary, URL, ROT13, Atbash and Morse."
        ctf="Challenges usually hand you the flag wrapped in one of these. Paste the blob, pick the encoding, and read the answer instead of guessing."
      />

      <Panel title="Codec" hint={`${LABELS[codec]} · ${dir === 'decode' ? 'decoding' : 'encoding'}`}>
        <div className="chips" style={{ marginBottom: 14 }}>
          {ORDER.map((id) => (
            <button
              key={id}
              type="button"
              className={`btn btn-sm ${id === codec ? 'btn-primary' : ''}`}
              onClick={() => setCodec(id)}
              aria-pressed={id === codec}
            >
              {LABELS[id]}
            </button>
          ))}
        </div>

        <div className="row" style={{ marginBottom: 14 }}>
          <div className="seg" role="group" aria-label="Direction">
            <button type="button" aria-pressed={dir === 'decode'} onClick={() => setDir('decode')}>Decode</button>
            <button type="button" aria-pressed={dir === 'encode'} onClick={() => setDir('encode')}>Encode</button>
          </div>
          <span className="small dim" style={{ fontFamily: 'var(--mono)', fontSize: 11 }}>
            {spec.what}
          </span>
        </div>

        <div className="field">
          <label htmlFor="codec-in">{dir === 'decode' ? 'Encoded input' : 'Plain input'}</label>
          <textarea
            id="codec-in"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder={dir === 'decode' ? 'Paste the encoded string, e.g. ZmxhZ3toZWxsb30=' : 'Type the text to encode'}
            spellCheck={false}
            rows={5}
          />
        </div>

        {hintUseful ? (
          <div className="row" style={{ marginBottom: 12 }}>
            <span className="small dim">This looks like {LABELS[hint]}.</span>
            <button type="button" className="btn btn-sm" onClick={() => setCodec(hint)}>Switch to {LABELS[hint]}</button>
          </div>
        ) : null}

        <Err>{error}</Err>

        <div className="field" style={{ marginTop: 6 }}>
          <span className="field-label">{dir === 'decode' ? 'Decoded output' : 'Encoded output'}</span>
          <Out value={value} rows={5} empty="Nothing to show yet" />
        </div>

        <div className="row">
          <button
            type="button"
            className="btn btn-sm"
            disabled={!value}
            onClick={() => { setInput(value); setDir(dir === 'decode' ? 'encode' : 'decode'); }}
          >
            Use output as input
          </button>
          {value ? <CopyBtn value={value} label="copy output" /> : null}
        </div>
      </Panel>
    </>
  );
}
