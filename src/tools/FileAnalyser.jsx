import { useMemo, useState } from 'react';
import { analyse } from '../lib/fileinfo.js';
import { ToolHead, Panel, Err, CopyBtn, Drop, Stat, bytesLabel, FlagHits } from '../components/ui.jsx';

export default function FileAnalyser() {
  const [file, setFile] = useState(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [filter, setFilter] = useState('');
  const [minLen, setMinLen] = useState(4);
  const [showHex, setShowHex] = useState(false);

  const onFile = async (f) => {
    setError('');
    setResult(null);
    setFile(f);
    try {
      const bytes = new Uint8Array(await f.arrayBuffer());
      setResult(await analyse(bytes, f.name));
    } catch (e) {
      setError(e.message || 'Could not read that file.');
    }
  };

  const strings = useMemo(() => {
    if (!result) return [];
    const needle = filter.trim().toLowerCase();
    return result.strings
      .filter((s) => s.length >= minLen)
      .filter((s) => (needle ? s.toLowerCase().includes(needle) : true))
      .slice(0, 400);
  }, [result, filter, minLen]);

  return (
    <>
      <ToolHead
        index="06"
        category="Forensics"
        title="File analyser"
        what="Identifies a file by its magic bytes rather than its extension, then pulls out strings, hashes, entropy, appended data and anything that looks like a flag."
        ctf="A file with the wrong extension is a classic opening move. This tells you what it really is, what text is buried in it, and whether something was glued onto the end."
      />

      <Panel title="File" hint={file ? file.name : 'any type'}>
        <Drop onFile={onFile} title={file ? file.name : 'Drop a file'} sub="read locally · nothing is uploaded" />
        <Err>{error}</Err>
      </Panel>

      {result ? (
        <>
          <Panel title="What it is" hint={result.info.confidence === 'signature' ? 'from the file signature' : 'from content analysis'}>
            <div className="stats">
              <Stat label="Real type" big>{result.info.type}</Stat>
              <Stat label="Size">{bytesLabel(result.size)}</Stat>
              <Stat label="MIME">{result.info.mime}</Stat>
              <Stat label="Entropy">{result.entropy.toFixed(2)} bits/byte</Stat>
            </div>
            <p className="small dim mt">{result.info.why}</p>
            {result.entropy > 7.6 ? (
              <p className="small dim">Entropy near 8 means the bytes are compressed or encrypted: look for a password, a key, or a second file inside.</p>
            ) : null}
            {result.notes.length ? result.notes.map((n) => (
              <p key={n} className="small" style={{ color: 'var(--gold-soft)' }}>{n}</p>
            )) : null}
            <FlagHits flags={result.flags} />
          </Panel>

          <Panel title="Digests" hint="copy to compare with a published hash">
            <div className="rows">
              {[['MD5', result.md5], ['SHA-256', result.sha256]].map(([label, value]) => (
                <div key={label} className="row-item" style={{ gridTemplateColumns: '76px 1fr 34px' }}>
                  <span className="key">{label}</span>
                  <span className="text">{value}</span>
                  <CopyBtn value={value} label="copy" />
                </div>
              ))}
            </div>
          </Panel>

          <Panel title="Strings" hint={`${result.strings.length} found`}>
            <div className="row" style={{ marginBottom: 12 }}>
              <input
                type="text"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                placeholder="Filter strings…"
                style={{ maxWidth: 260 }}
                aria-label="Filter strings"
              />
              <select value={minLen} onChange={(e) => setMinLen(Number(e.target.value))} aria-label="Minimum length" style={{ maxWidth: 170 }}>
                {[4, 6, 8, 12, 20].map((n) => <option key={n} value={n}>min length {n}</option>)}
              </select>
              <CopyBtn value={result.strings.join('\n')} label="copy all" />
            </div>
            <div className="out" style={{ maxHeight: 340 }}>
              {strings.length ? strings.join('\n') : 'No printable strings matched.'}
            </div>
          </Panel>

          <Panel title="First 128 bytes" hint="offset · hex · ascii">
            <div className="row" style={{ marginBottom: 10 }}>
              <button type="button" className={`btn btn-sm ${showHex ? 'btn-primary' : ''}`} aria-pressed={showHex} onClick={() => setShowHex((v) => !v)}>
                {showHex ? 'Hide hex dump' : 'Show hex dump'}
              </button>
            </div>
            {showHex ? <pre className="out" style={{ maxHeight: 260 }}>{result.headHex}</pre> : null}
          </Panel>
        </>
      ) : null}
    </>
  );
}
