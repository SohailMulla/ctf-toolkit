import { useEffect, useState } from 'react';
import Codec from './tools/Codec.jsx';
import Caesar from './tools/Caesar.jsx';
import HashId from './tools/HashId.jsx';
import HashCalc from './tools/HashCalc.jsx';
import Stego from './tools/Stego.jsx';
import FileAnalyser from './tools/FileAnalyser.jsx';
import Xor from './tools/Xor.jsx';

const TOOLS = [
  { id: 'codec', short: 'Codec', num: '01', name: 'Codec', Component: Codec },
  { id: 'caesar', short: 'Caesar', num: '02', name: 'Caesar shifts', Component: Caesar },
  { id: 'hash-id', short: 'Hash ID', num: '03', name: 'Hash identifier', Component: HashId },
  { id: 'hash-calc', short: 'Hash calc', num: '04', name: 'Hash calculator', Component: HashCalc },
  { id: 'stego', short: 'Stego', num: '05', name: 'PNG steganography', Component: Stego },
  { id: 'file', short: 'File', num: '06', name: 'File analyser', Component: FileAnalyser },
  { id: 'xor', short: 'XOR', num: '07', name: 'XOR brute force', Component: Xor },
];

function currentId() {
  const hash = window.location.hash.replace(/^#\/?/, '');
  return TOOLS.some((t) => t.id === hash) ? hash : TOOLS[0].id;
}

export default function App() {
  const [active, setActive] = useState(currentId);

  useEffect(() => {
    const onHash = () => setActive(currentId());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const select = (id) => {
    setActive(id);
    if (window.location.hash !== `#${id}`) window.location.hash = id;
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const tool = TOOLS.find((t) => t.id === active) || TOOLS[0];
  const Current = tool.Component;

  return (
    <>
      <header className="topbar">
        <div className="brand">
          CTF<span className="slash">/</span>Toolkit
          <span className="tag">field kit</span>
        </div>
        <div className="topbar-right">
          <span className="pill"><span className="dot" />runs on your device</span>
          <a className="icon-link" href="https://github.com/SohailMulla/ctf-toolkit" target="_blank" rel="noreferrer">source</a>
        </div>
      </header>

      <div className="shell">
        <nav className="rail" aria-label="Tools">
          <div className="rail-label">Tools</div>
          {TOOLS.map((t) => (
            <button
              key={t.id}
              type="button"
              className={t.id === active ? 'active' : ''}
              aria-current={t.id === active ? 'page' : undefined}
              onClick={() => select(t.id)}
            >
              <span className="num">{t.num}</span>
              <span className="name">{t.name}</span>
              <span className="short">{t.short}</span>
            </button>
          ))}
        </nav>

        <main className="stage">
          <section className="hero">
            <div className="kicker">Capture the flag field kit</div>
            <h1>Seven tools for the<br />first ten minutes<span className="accent">.</span></h1>
            <p>
              The checks you run before you know what the challenge is: is it base64, what hash is this,
              is there data hidden in the image. Everything runs in this tab. No uploads, no accounts, no network calls.
            </p>
            <div className="hero-meta">
              <span>7 tools</span>
              <span>100% client-side</span>
              <span>works offline once loaded</span>
            </div>
          </section>

          <Current />

          <footer className="footer">
            <span>CTF Toolkit · built for Sohail Mulla</span>
            <span>Nothing you paste leaves the browser</span>
          </footer>
        </main>
      </div>
    </>
  );
}
