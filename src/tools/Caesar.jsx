import { useMemo, useState } from 'react';
import { caesarBrute } from '../lib/codec.js';
import { scoreText, findFlags } from '../lib/english.js';
import { ToolHead, Panel, CopyBtn, Err } from '../components/ui.jsx';

export default function Caesar() {
  const [input, setInput] = useState('');
  const [onlyReadable, setOnlyReadable] = useState(false);

  const rows = useMemo(() => {
    if (!input.trim()) return [];
    return caesarBrute(input)
      .map((r) => ({ ...r, score: scoreText(r.text), flags: findFlags(r.text) }))
      .sort((a, b) => b.score - a.score);
  }, [input]);

  const best = rows.length ? rows[0].score : 0;
  const visible = onlyReadable ? rows.filter((r) => r.score >= 45) : rows;
  const ranked = [...rows].sort((a, b) => a.shift - b.shift);

  return (
    <>
      <ToolHead
        index="02"
        category="Classical ciphers"
        title="Caesar shifts"
        what="Applies all 26 rotations of the alphabet to your text at once and ranks them by how much each result reads like English."
        ctf="When a string has the right word lengths but the wrong letters, it is usually a rotation. The readable line is the plaintext."
      />

      <Panel title="Input" hint="all 26 shifts, ranked">
        <div className="field">
          <label htmlFor="caesar-in">Ciphertext</label>
          <textarea
            id="caesar-in"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="e.g. Wkh iodj lv klgghq lq wkh sl[lv"
            spellCheck={false}
            rows={3}
          />
        </div>
        <div className="row">
          <button
            type="button"
            className={`btn btn-sm ${onlyReadable ? 'btn-primary' : ''}`}
            onClick={() => setOnlyReadable((v) => !v)}
            aria-pressed={onlyReadable}
          >
            {onlyReadable ? 'Showing readable only' : 'Hide the noise'}
          </button>
          <span className="small dim">{input.trim() ? `${rows.length} shifts scored` : 'Scores update as you type'}</span>
        </div>
        <Err>{input && !/[a-z]/i.test(input) ? 'This text has no letters to rotate.' : null}</Err>
      </Panel>

      {rows.length ? (
        <Panel title="Every shift" hint={`best guess: shift ${rows[0].shift}${rows[0].shift > 13 ? ` (or \u2212${26 - rows[0].shift})` : ''}`}>
          <div className="rows">
            {(onlyReadable ? visible : ranked).map((r) => (
              <div key={r.shift} className={`row-item ${r.score === best ? 'best' : ''}`}>
                <span className="key">{String(r.shift).padStart(2, '0')}{r.shift === 13 ? ' rot13' : ''}</span>
                <span>
                  <span className="text">{r.text}</span>
                  <span className="bar"><span style={{ width: `${Math.max(2, r.score)}%` }} /></span>
                </span>
                <span className="score">{r.score}</span>
                <CopyBtn value={r.text} label="copy" />
              </div>
            ))}
          </div>
          {onlyReadable && !visible.length ? <p className="small dim">No shift scored as readable. Turn the filter off and read the list by eye.</p> : null}
          <p className="small dim mt">
            Score is how English-like the line looks: letter frequency, common words, and flag patterns. Shift 0 is your input unchanged.
          </p>
        </Panel>
      ) : null}
    </>
  );
}
