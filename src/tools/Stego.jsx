import { useMemo, useRef, useState } from 'react';
import { capacityBytes, buildPayload, embed, extract } from '../lib/stego.js';
import { ToolHead, Panel, Err, CopyBtn, Drop, bytesLabel } from '../components/ui.jsx';

async function loadImageData(file) {
  const bitmap = await createImageBitmap(file);
  const canvas = document.createElement('canvas');
  canvas.width = bitmap.width;
  canvas.height = bitmap.height;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(bitmap, 0, 0);
  const data = ctx.getImageData(0, 0, bitmap.width, bitmap.height);
  bitmap.close?.();
  return data;
}

function imageDataToCanvas(imageData) {
  const canvas = document.createElement('canvas');
  canvas.width = imageData.width;
  canvas.height = imageData.height;
  const ctx = canvas.getContext('2d');
  ctx.putImageData(imageData, 0, 0);
  return canvas;
}

function canvasToBlobUrl(canvas) {
  return new Promise((resolve) => canvas.toBlob((blob) => resolve(URL.createObjectURL(blob)), 'image/png'));
}

export default function Stego() {
  const [mode, setMode] = useState('hide');

  const [carrier, setCarrier] = useState(null);
  const [message, setMessage] = useState('');
  const [payloadFile, setPayloadFile] = useState(null);
  const [built, setBuilt] = useState(null);
  const [hideError, setHideError] = useState('');

  const [probe, setProbe] = useState(null);
  const [extracted, setExtracted] = useState(null);
  const [extractError, setExtractError] = useState('');
  const revoke = useRef([]);

  const capacity = carrier ? capacityBytes(carrier.imageData.width, carrier.imageData.height) : 0;
  const payloadBytes = useMemo(() => {
    if (payloadFile) return payloadFile.size;
    return new TextEncoder().encode(message).length;
  }, [payloadFile, message]);
  const overhead = payloadFile ? 10 + payloadFile.name.length + 1 : 10;
  const fits = carrier && payloadBytes + overhead <= capacity;

  const loadCarrier = async (file) => {
    setHideError('');
    setBuilt(null);
    try {
      const imageData = await loadImageData(file);
      revoke.current.forEach((u) => URL.revokeObjectURL(u));
      revoke.current = [];
      setCarrier({ file, imageData });
    } catch (e) {
      setHideError('That file could not be read as an image. Use a PNG or JPEG.');
    }
  };

  const hide = async () => {
    setHideError('');
    if (!carrier) { setHideError('Choose a carrier image first.'); return; }
    if (!payloadFile && !message) { setHideError('Type a message or choose a file to hide.'); return; }
    try {
      let bytes;
      let name = null;
      if (payloadFile) {
        bytes = new Uint8Array(await payloadFile.arrayBuffer());
        name = payloadFile.name;
      } else {
        bytes = new TextEncoder().encode(message);
      }
      const payload = buildPayload(bytes, name);
      if (payload.length > capacity) { setHideError(`Payload is ${bytesLabel(payload.length)} but this image holds ${bytesLabel(capacity)}.`); return; }
      const { imageData } = embed(carrier.imageData, payload);
      const canvas = imageDataToCanvas(imageData);
      const url = await canvasToBlobUrl(canvas);
      revoke.current.push(url);
      // Read the result back immediately: this is the same path a solver would use.
      const check = extract(imageData);
      const verified = check.found && check.bytes.length === bytes.length;
      setBuilt({ url, size: payload.length, verified, width: imageData.width, height: imageData.height, isFile: Boolean(name), name });
    } catch (e) {
      setHideError(e.message || 'Could not embed the payload.');
    }
  };

  const inspect = async (file) => {
    setExtractError('');
    setExtracted(null);
    try {
      const imageData = await loadImageData(file);
      setProbe({ file, imageData });
      const res = extract(imageData);
      if (!res.found) {
        setExtracted({ found: false, preview: res.preview ? [...res.preview.subarray(0, 32)].map((b) => b.toString(16).padStart(2, '0')).join(' ') : '', capacity: res.capacity, error: res.error });
        return;
      }
      if (res.isFile) {
        const blob = new Blob([res.bytes]);
        const url = URL.createObjectURL(blob);
        revoke.current.push(url);
        setExtracted({ found: true, isFile: true, name: res.filename || 'extracted.bin', url, size: res.bytes.length });
      } else {
        setExtracted({ found: true, isFile: false, text: new TextDecoder().decode(res.bytes), size: res.bytes.length });
      }
    } catch (e) {
      setExtractError('That file could not be read as an image. Use the PNG you hid data in.');
    }
  };

  return (
    <>
      <ToolHead
        index="05"
        category="Steganography"
        title="PNG steganography"
        what="Hides text or a file in the lowest bit of each colour channel of a PNG, and pulls it back out. Three bits per pixel, no visible change."
        ctf="Image challenges hide the flag in the pixel data rather than after the image. Hide something yourself first, then run the extractor on it to see what the challenge looks like from the other side."
      />

      <div className="seg" style={{ marginBottom: 18 }} role="group" aria-label="Mode">
        <button type="button" aria-pressed={mode === 'hide'} onClick={() => setMode('hide')}>Hide</button>
        <button type="button" aria-pressed={mode === 'extract'} onClick={() => setMode('extract')}>Extract</button>
      </div>

      {mode === 'hide' ? (
        <>
          <Panel title="Carrier image" hint={carrier ? `${carrier.imageData.width}×${carrier.imageData.height} · holds ${bytesLabel(capacity)}` : 'PNG or JPEG'}>
            <Drop onFile={loadCarrier} accept="image/*" title={carrier ? carrier.file.name : 'Drop a PNG'} sub="the payload goes into its pixels" />
            {carrier ? (
              <div className="row mt">
                <span className="small dim mono">Capacity {bytesLabel(capacity)} · payload {bytesLabel(payloadBytes + overhead)}</span>
                <button type="button" className="btn btn-sm" onClick={() => { setCarrier(null); setBuilt(null); }}>Remove</button>
              </div>
            ) : null}
          </Panel>

          <Panel title="Payload" hint={payloadFile ? payloadFile.name : `${payloadBytes} bytes`}>
            <div className="field">
              <label htmlFor="stego-msg">Message to hide</label>
              <textarea
                id="stego-msg"
                value={message}
                onChange={(e) => { setMessage(e.target.value); setPayloadFile(null); }}
                placeholder="e.g. flag{hidden_in_the_low_bits}"
                spellCheck={false}
                rows={3}
              />
            </div>
            <Drop onFile={(f) => { setPayloadFile(f); setMessage(''); }} title="Or hide a whole file" sub="any type · stored inside the PNG" />
            <Err>{hideError}</Err>
            <div className="row mt">
              <button type="button" className="btn btn-primary" onClick={hide} disabled={!carrier || !fits}>Hide it</button>
              {carrier && !fits ? <span className="small" style={{ color: 'var(--err)' }}>Payload does not fit in this image.</span> : null}
            </div>
          </Panel>

          {built ? (
            <Panel title="Result" hint={built.verified ? 'read back and verified' : 'written'}>
              <div className="row" style={{ alignItems: 'flex-start', gap: 18 }}>
                <img src={built.url} alt="Carrier with the payload embedded" style={{ maxWidth: 220, border: '1px solid var(--line)' }} />
                <div style={{ flex: 1, minWidth: 200 }}>
                  <div className="kv"><dt>Payload</dt><dd>{built.isFile ? built.name : 'text'} · {bytesLabel(built.size)}</dd></div>
                  <div className="kv"><dt>Image</dt><dd>{built.width}×{built.height} PNG</dd></div>
                  <div className="kv"><dt>Self-check</dt><dd>{built.verified ? 'extracted back correctly' : 'could not verify'}</dd></div>
                  <a className="btn btn-primary mt" href={built.url} download="ctf-stego.png" style={{ display: 'inline-block' }}>Download PNG</a>
                  <p className="small dim mt">Same pixel size, same look. The change is one bit per colour channel.</p>
                </div>
              </div>
            </Panel>
          ) : null}
        </>
      ) : (
        <>
          <Panel title="Suspect image" hint={probe ? `${probe.imageData.width}×${probe.imageData.height}` : 'PNG'}>
            <Drop onFile={inspect} accept="image/*" title="Drop the image" sub="reads the lowest bit of every pixel" />
            <Err>{extractError}</Err>
          </Panel>

          {extracted ? (
            <Panel title="Extracted" hint={extracted.found ? `${bytesLabel(extracted.size)}` : 'nothing found'}>
              {extracted.found && !extracted.isFile ? (
                <>
                  <div className="field-label">Message</div>
                  <div className="out-wrap">
                    <pre className="out">{extracted.text}</pre>
                    <span className="copy"><CopyBtn value={extracted.text} /></span>
                  </div>
                </>
              ) : null}
              {extracted.found && extracted.isFile ? (
                <div>
                  <p className="small">A file was hidden in this image.</p>
                  <div className="kv"><dt>Name</dt><dd>{extracted.name}</dd></div>
                  <div className="kv"><dt>Size</dt><dd>{bytesLabel(extracted.size)}</dd></div>
                  <a className="btn btn-primary mt" href={extracted.url} download={extracted.name} style={{ display: 'inline-block' }}>Download file</a>
                </div>
              ) : null}
              {!extracted.found ? (
                <div>
                  <p className="small" style={{ color: 'var(--err)' }}>
                    {extracted.error || 'No CTF Toolkit header in the low bits of this image.'}
                  </p>
                  <p className="small dim">
                    This extractor only reads what this page writes (a CTFK1 header). A challenge may use a different
                    scheme, a different channel order, or hide data after the image end instead. Check the file analyser
                    for appended data, and read the first low bits below.
                  </p>
                  {extracted.preview ? <div className="out">{extracted.preview}</div> : null}
                </div>
              ) : null}
            </Panel>
          ) : null}
        </>
      )}

      <Panel title="How it works">
        <ul className="small dim" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.8 }}>
          <li>Each pixel has red, green and blue values from 0 to 255. The lowest bit of each is replaced with one bit of the payload.</li>
          <li>Three bits per pixel means a 1000×1000 PNG holds about 366 KB. The alpha channel is left alone.</li>
          <li>A short header (<span className="mono">CTFK1</span>, a type flag, a length, and a filename for files) lets the extractor know what it is reading.</li>
          <li>PNG is lossless, so the bits survive saving. Re-compressing to JPEG would destroy them, which is why the output is always PNG.</li>
        </ul>
      </Panel>
    </>
  );
}
