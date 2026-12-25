import { useCallback, useEffect, useRef, useState } from 'react';

export function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    return navigator.clipboard.writeText(text).catch(() => fallbackCopy(text));
  }
  return Promise.resolve(fallbackCopy(text));
}

function fallbackCopy(text) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.top = '-1000px';
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand('copy'); } catch (e) { /* nothing else to try */ }
  document.body.removeChild(ta);
}

export function CopyBtn({ value, label = 'copy', className = '' }) {
  const [done, setDone] = useState(false);
  const timer = useRef(null);
  useEffect(() => () => clearTimeout(timer.current), []);
  const onClick = useCallback(() => {
    copyText(value == null ? '' : String(value));
    setDone(true);
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setDone(false), 1200);
  }, [value]);
  return (
    <button type="button" className={`copy-btn ${done ? 'done' : ''} ${className}`} onClick={onClick} aria-label={`Copy ${label}`}>
      {done ? 'copied' : label}
    </button>
  );
}

export function Panel({ title, hint, children, className = '' }) {
  return (
    <section className={`panel ${className}`}>
      {(title || hint) && (
        <div className="panel-head">
          <span className="title">{title}</span>
          {hint ? <span className="hint">{hint}</span> : null}
        </div>
      )}
      <div className="panel-body">{children}</div>
    </section>
  );
}

export function ToolHead({ index, category, title, what, ctf }) {
  return (
    <div className="tool-head">
      <div className="eyebrow">{index} / {category}</div>
      <h2>{title}</h2>
      <p className="what">{what}</p>
      {ctf ? (
        <div className="ctf-note">
          <span className="label">In a CTF</span>
          <span>{ctf}</span>
        </div>
      ) : null}
    </div>
  );
}

export function Out({ value, placeholder = 'Output appears here', rows = 8, empty }) {
  const has = value !== undefined && value !== null && String(value).length > 0;
  return (
    <div className="out-wrap">
      <pre className={`out ${has ? '' : 'empty'}`} style={{ minHeight: rows * 21 }}>{has ? value : (empty || placeholder)}</pre>
      {has ? <span className="copy"><CopyBtn value={value} /></span> : null}
    </div>
  );
}

export function Err({ children }) {
  if (!children) return null;
  return <div className="err">{children}</div>;
}

export function Drop({ onFile, accept = '*', title = 'Drop a file', sub = 'or click to choose', multiple = false }) {
  const [over, setOver] = useState(false);
  const inputRef = useRef(null);
  const handle = (files) => {
    if (!files || !files.length) return;
    onFile(multiple ? [...files] : files[0]);
  };
  return (
    <label
      className={`drop ${over ? 'over' : ''}`}
      onDragOver={(e) => { e.preventDefault(); setOver(true); }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => { e.preventDefault(); setOver(false); handle(e.dataTransfer.files); }}
    >
      <strong>{title}</strong>
      <span>{sub}</span>
      <input ref={inputRef} type="file" accept={accept} multiple={multiple} onChange={(e) => handle(e.target.files)} />
    </label>
  );
}

export function Stat({ label, children, big = false }) {
  return (
    <div className="stat">
      <dt>{label}</dt>
      <dd className={big ? 'big' : ''}>{children}</dd>
    </div>
  );
}

export function bytesLabel(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export function FlagHits({ flags }) {
  if (!flags || !flags.length) return null;
  return (
    <div className="mt">
      <div className="field-label" style={{ marginBottom: 6 }}>Flag-shaped strings found</div>
      <div>
        {flags.map((f) => (
          <span className="flag-hit" key={f}>{f}</span>
        ))}
      </div>
    </div>
  );
}
