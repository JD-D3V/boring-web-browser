// Copyright 2026 boring. BSD style license.

// Node.js unit tests for qr_decoder.js (Wave 21A).
// Usage: node --test boring-core/components/boring/guards/test_qr_decoder.js

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {test} = require('node:test');

const source = fs.readFileSync(path.join(__dirname, 'qr_decoder.js'), 'utf8');
const decoder = vm.runInNewContext(source, {});

// ---- Minimal ISO/IEC 18004 QR Encoder (V1..V4, L/M/Q/H, byte/alphanumeric) ----

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  return (a === 0 || b === 0) ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsEncode(data, ecCount) {
  let gen = [1];
  for (let i = 0; i < ecCount; i++) {
    const next = new Array(gen.length + 1).fill(0);
    const root = GF_EXP[i];
    for (let j = 0; j < gen.length; j++) {
      next[j] ^= gen[j];
      next[j + 1] ^= gfMul(gen[j], root);
    }
    gen = next;
  }
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecCount - 1] = 0;
    for (let j = 0; j < ecCount; j++) {
      rem[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return rem;
}

// [totalCw, ecPerBlock, blocks] per version (1..4) and ecIndex (0=L,1=M,2=Q,3=H).
const ENC_SPECS = {
  1: [[26, 7, 1], [26, 10, 1], [26, 13, 1], [26, 17, 1]],
  2: [[44, 10, 1], [44, 16, 1], [44, 22, 1], [44, 28, 1]],
  3: [[70, 15, 1], [70, 26, 1], [70, 18, 2], [70, 22, 2]],
  4: [[100, 20, 1], [100, 18, 2], [100, 26, 2], [100, 16, 4]],
};
const EC_FMT_CODE = [1, 0, 3, 2];  // L=01, M=00, Q=11, H=10
const ALIGN_POS = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26]};
const ALNUM = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';

function maskPredicate(mask, r, c) {
  switch (mask) {
    case 0: return ((r + c) & 1) === 0;
    case 1: return (r & 1) === 0;
    case 2: return (c % 3) === 0;
    case 3: return ((r + c) % 3) === 0;
    case 4: return (((r >> 1) + Math.floor(c / 3)) & 1) === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return ((((r * c) % 2) + ((r * c) % 3)) & 1) === 0;
    case 7: return ((((r + c) & 1) + ((r * c) % 3)) & 1) === 0;
    default: return false;
  }
}

function encodeQrMatrix(text, {version = 1, ecLevel = 'M', mode = 'byte', mask = 0} = {}) {
  const ecIndex = ['L', 'M', 'Q', 'H'].indexOf(ecLevel);
  assert.ok(ecIndex >= 0);
  const [totalCw, ecPerBlock, numBlocks] = ENC_SPECS[version][ecIndex];
  const totalDataCw = totalCw - ecPerBlock * numBlocks;

  const bits = [];
  function pushBits(val, n) {
    for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1);
  }

  if (mode === 'byte') {
    const bytes = Buffer.from(text, 'utf8');
    pushBits(0b0100, 4);
    pushBits(bytes.length, 8);
    for (const b of bytes) pushBits(b, 8);
  } else if (mode === 'alphanumeric') {
    pushBits(0b0010, 4);
    pushBits(text.length, 9);
    for (let i = 0; i < text.length; i += 2) {
      const a = ALNUM.indexOf(text[i]);
      assert.ok(a >= 0, `non-alnum char ${text[i]}`);
      if (i + 1 < text.length) {
        const b = ALNUM.indexOf(text[i + 1]);
        assert.ok(b >= 0);
        pushBits(a * 45 + b, 11);
      } else {
        pushBits(a, 6);
      }
    }
  } else if (mode === 'numeric') {
    pushBits(0b0001, 4);
    pushBits(text.length, 10);
    for (let i = 0; i < text.length; i += 3) {
      const chunk = text.slice(i, i + 3);
      pushBits(parseInt(chunk, 10), chunk.length === 3 ? 10 : chunk.length === 2 ? 7 : 4);
    }
  } else {
    throw new Error(`Unsupported mode: ${mode}`);
  }

  const maxBits = totalDataCw * 8;
  assert.ok(bits.length <= maxBits, `Payload too long for V${version}-${ecLevel}: ${bits.length} > ${maxBits}`);
  const termLen = Math.min(4, maxBits - bits.length);
  pushBits(0, termLen);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataCw = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    dataCw.push(b);
  }
  const padBytes = [0xec, 0x11];
  let pi = 0;
  while (dataCw.length < totalDataCw) {
    dataCw.push(padBytes[pi++ & 1]);
  }

  // Split into blocks, compute RS, and interleave.
  const dataPerBlock = Math.floor(totalDataCw / numBlocks);
  const dataBlocks = [];
  const ecBlocks = [];
  let off = 0;
  for (let b = 0; b < numBlocks; b++) {
    const slice = Uint8Array.from(dataCw.slice(off, off + dataPerBlock));
    off += dataPerBlock;
    dataBlocks.push(slice);
    ecBlocks.push(rsEncode(slice, ecPerBlock));
  }
  const interleaved = [];
  for (let i = 0; i < dataPerBlock; i++) {
    for (let b = 0; b < numBlocks; b++) interleaved.push(dataBlocks[b][i]);
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (let b = 0; b < numBlocks; b++) interleaved.push(ecBlocks[b][i]);
  }

  const dim = 17 + 4 * version;
  const mat = new Uint8Array(dim * dim);
  const isFn = new Uint8Array(dim * dim);

  function setFn(r, c, dark) {
    if (r < 0 || r >= dim || c < 0 || c >= dim) return;
    mat[r * dim + c] = dark ? 1 : 0;
    isFn[r * dim + c] = 1;
  }

  function placeFinder(top, left) {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || r >= dim || c < 0 || c >= dim) continue;
        const border = dr === -1 || dr === 7 || dc === -1 || dc === 7;
        const outer = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inner = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFn(r, c, !border && (outer || inner));
      }
    }
  }

  placeFinder(0, 0);
  placeFinder(0, dim - 7);
  placeFinder(dim - 7, 0);

  for (let i = 8; i < dim - 8; i++) {
    setFn(6, i, (i & 1) === 0);
    setFn(i, 6, (i & 1) === 0);
  }

  for (const cr of ALIGN_POS[version]) {
    for (const cc of ALIGN_POS[version]) {
      if ((cr < 9 && cc < 9) || (cr < 9 && cc >= dim - 8) || (cr >= dim - 8 && cc < 9)) {
        continue;
      }
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          setFn(cr + dr, cc + dc, dark);
        }
      }
    }
  }

  // Reserve format strips and set dark module.
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      isFn[8 * dim + i] = 1;
      isFn[i * dim + 8] = 1;
    }
  }
  for (let i = 0; i < 8; i++) {
    isFn[8 * dim + (dim - 1 - i)] = 1;
    isFn[(dim - 1 - i) * dim + 8] = 1;
  }
  setFn(4 * version + 9, 8, true);

  // Place data bits in zigzag order with mask applied.
  let bitIdx = 0;
  let upward = true;
  for (let rightCol = dim - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) rightCol = 5;
    for (let vert = 0; vert < dim; vert++) {
      const r = upward ? (dim - 1 - vert) : vert;
      for (let dx = 0; dx < 2; dx++) {
        const c = rightCol - dx;
        const idx = r * dim + c;
        if (isFn[idx]) continue;
        let bit = 0;
        if (bitIdx < interleaved.length * 8) {
          bit = (interleaved[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        if (maskPredicate(mask, r, c)) bit ^= 1;
        mat[idx] = bit;
      }
    }
    upward = !upward;
  }

  // Compute and write BCH(15,5) format bits.
  const fmtData = (EC_FMT_CODE[ecIndex] << 3) | mask;
  let rem = fmtData << 10;
  for (let b = 14; b >= 10; b--) {
    if ((rem >> b) & 1) rem ^= 0x537 << (b - 10);
  }
  const fmtBits = ((fmtData << 10) | rem) ^ 0x5412;
  const pCoords = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  for (let i = 0; i < 15; i++) {
    const bit = (fmtBits >> (14 - i)) & 1;
    mat[pCoords[i][0] * dim + pCoords[i][1]] = bit;
  }
  for (let i = 0; i < 7; i++) {
    mat[(dim - 1 - i) * dim + 8] = (fmtBits >> (14 - i)) & 1;
  }
  for (let i = 0; i < 8; i++) {
    mat[8 * dim + (dim - 8 + i)] = (fmtBits >> (7 - i)) & 1;
  }

  return {mat, dim};
}

function renderMatrixToRgba(mat, dim, {scale = 4, quiet = 4, invert = false, transparentBg = false, rotateDeg = 0} = {}) {
  const totalMod = dim + 2 * quiet;
  const width = totalMod * scale;
  const height = totalMod * scale;
  const rgba = new Uint8ClampedArray(width * height * 4);

  function sampleMod(r, c) {
    let mr = r;
    let mc = c;
    if (rotateDeg === 90) {
      mr = dim - 1 - c;
      mc = r;
    } else if (rotateDeg === 180) {
      mr = dim - 1 - r;
      mc = dim - 1 - c;
    } else if (rotateDeg === 270) {
      mr = c;
      mc = dim - 1 - r;
    }
    if (mr < 0 || mr >= dim || mc < 0 || mc >= dim) return 0;
    return mat[mr * dim + mc];
  }

  for (let y = 0; y < height; y++) {
    const mr = Math.floor(y / scale) - quiet;
    for (let x = 0; x < width; x++) {
      const mc = Math.floor(x / scale) - quiet;
      let dark = sampleMod(mr, mc) === 1;
      if (invert) dark = !dark;
      const off = (y * width + x) * 4;
      if (transparentBg && !dark) {
        rgba[off] = 0;
        rgba[off + 1] = 0;
        rgba[off + 2] = 0;
        rgba[off + 3] = 0;
      } else {
        const lum = dark ? 16 : 248;
        rgba[off] = lum;
        rgba[off + 1] = lum;
        rgba[off + 2] = lum;
        rgba[off + 3] = 255;
      }
    }
  }
  return {rgba, width, height};
}

// ---- Unit tests ----

test('decoder module is frozen, leaks no globals, has zero network calls or forbidden tokens', () => {
  assert.ok(Object.isFrozen(decoder));
  const ctx = vm.createContext({});
  vm.runInContext(source, ctx);
  assert.deepEqual(Object.keys(ctx), []);
  assert.equal(source.includes(')BORINGJS'), false);
  assert.equal(source.includes(String.fromCharCode(0x2014)), false);
  assert.equal(/\bfetch\s*\(/.test(source), false);
  assert.equal(/\bXMLHttpRequest\b/.test(source), false);
  assert.equal(/\bWebSocket\b/.test(source), false);
});

test('decodes QR Versions 1-4 byte mode across EC levels and masks', () => {
  const cases = [
    {text: 'https://a.invalid', version: 1, ecLevel: 'L', mask: 0, scale: 4, quiet: 4},
    {text: 'https://safe.invalid/hi', version: 2, ecLevel: 'M', mask: 3, scale: 5, quiet: 4},
    {text: 'https://docs.invalid/guide?id=4', version: 3, ecLevel: 'Q', mask: 5, scale: 4, quiet: 3},
    {text: 'https://portal.invalid/account/verify?id=99&lang=en', version: 4, ecLevel: 'M', mask: 7, scale: 6, quiet: 4},
    {text: 'javascript:alert(1)', version: 2, ecLevel: 'Q', mask: 2, scale: 4, quiet: 4},
    {text: 'ms-msdt:/id PCWDiag', version: 2, ecLevel: 'M', mask: 6, scale: 4, quiet: 4},
  ];
  for (const tc of cases) {
    const {mat, dim} = encodeQrMatrix(tc.text, tc);
    const {rgba, width, height} = renderMatrixToRgba(mat, dim, {scale: tc.scale, quiet: tc.quiet});
    const res = decoder.decodeQrFromRgba(rgba, width, height);
    assert.equal(res.ok, true, `Failed V${tc.version}-${tc.ecLevel} mask ${tc.mask}: ${res.error}`);
    assert.equal(res.payload, tc.text);
    assert.equal(res.version, tc.version);
    assert.equal(res.ecLevel, tc.ecLevel);
    assert.equal(res.mode, 'byte');
  }
});

test('decodes alphanumeric and numeric QR payloads across Versions 1-4', () => {
  const alnumCases = [
    {text: 'HTTPS://EXAMPLE.INVALID/QR1', version: 2, ecLevel: 'M', mode: 'alphanumeric', mask: 1},
    {text: 'TEL:+1-800-555-0199/QR-CHECK', version: 3, ecLevel: 'M', mode: 'alphanumeric', mask: 4},
    {text: '12345678901234567890', version: 1, ecLevel: 'M', mode: 'numeric', mask: 2},
  ];
  for (const tc of alnumCases) {
    const {mat, dim} = encodeQrMatrix(tc.text, tc);
    const {rgba, width, height} = renderMatrixToRgba(mat, dim, {scale: 4, quiet: 4});
    const res = decoder.decodeQrFromRgba(rgba, width, height);
    assert.equal(res.ok, true, `Failed ${tc.mode}: ${res.error}`);
    assert.equal(res.payload, tc.text);
    assert.equal(res.mode, tc.mode);
  }
});

test('handles 90/180/270 rotation, inverted colors, transparent PNGs, and RS bit errors', () => {
  const payload = 'https://rot.invalid/p';
  const {mat, dim} = encodeQrMatrix(payload, {version: 2, ecLevel: 'M', mask: 4});

  for (const rotateDeg of [90, 180, 270]) {
    const img = renderMatrixToRgba(mat, dim, {scale: 4, quiet: 4, rotateDeg});
    const res = decoder.decodeQrFromRgba(img.rgba, img.width, img.height);
    assert.equal(res.ok, true, `Rotation ${rotateDeg} failed: ${res.error}`);
    assert.equal(res.payload, payload);
  }

  // Inverted light-on-dark QR.
  const inv = renderMatrixToRgba(mat, dim, {scale: 4, quiet: 4, invert: true});
  const invRes = decoder.decodeQrFromRgba(inv.rgba, inv.width, inv.height);
  assert.equal(invRes.ok, true);
  assert.equal(invRes.payload, payload);

  // Transparent background PNG QR.
  const trans = renderMatrixToRgba(mat, dim, {scale: 4, quiet: 4, transparentBg: true});
  const transRes = decoder.decodeQrFromRgba(trans.rgba, trans.width, trans.height);
  assert.equal(transRes.ok, true);
  assert.equal(transRes.payload, payload);

  // Flip 3 data modules (within V2-M 8-byte RS capacity) and verify recovery.
  const damaged = mat.slice();
  damaged[12 * dim + 12] ^= 1;
  damaged[14 * dim + 15] ^= 1;
  damaged[16 * dim + 11] ^= 1;
  const dmgImg = renderMatrixToRgba(damaged, dim, {scale: 4, quiet: 4});
  const dmgRes = decoder.decodeQrFromRgba(dmgImg.rgba, dmgImg.width, dmgImg.height);
  assert.equal(dmgRes.ok, true);
  assert.equal(dmgRes.payload, payload);
});

test('rejects non-QR noise images and enforces strict dimension/buffer bounds', () => {
  // Solid white, solid black, checkerboard, deterministic pseudo-random noise.
  const w = 120;
  const h = 120;
  const solidWhite = new Uint8Array(w * h).fill(255);
  assert.equal(decoder.decodeQrFromGrayscale(solidWhite, w, h).ok, false);

  const solidBlack = new Uint8Array(w * h).fill(0);
  assert.equal(decoder.decodeQrFromGrayscale(solidBlack, w, h).ok, false);

  const checker = new Uint8Array(w * h);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      checker[y * w + x] = ((x >> 2) + (y >> 2)) & 1 ? 0 : 255;
    }
  }
  assert.equal(decoder.decodeQrFromGrayscale(checker, w, h).ok, false);

  const noise = new Uint8Array(w * h);
  let seed = 0x12345678;
  for (let i = 0; i < noise.length; i++) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    noise[i] = (seed >>> 24) & 0xff;
  }
  assert.equal(decoder.decodeQrFromGrayscale(noise, w, h).ok, false);

  // Bounds safety: negative, zero, too small, > 2048, truncated buffer.
  assert.equal(decoder.decodeQrFromGrayscale(null, 100, 100).ok, false);
  assert.equal(decoder.decodeQrFromGrayscale(new Uint8Array(100), 0, 100).ok, false);
  assert.equal(decoder.decodeQrFromGrayscale(new Uint8Array(100), -25, 25).ok, false);
  assert.equal(decoder.decodeQrFromGrayscale(new Uint8Array(400), 20, 20).ok, false);
  assert.equal(decoder.decodeQrFromGrayscale(new Uint8Array(10), 2049, 2049).error, 'dimension_out_of_bounds');
  assert.equal(decoder.decodeQrFromRgba(new Uint8Array(10), 4096, 4096).error, 'dimension_out_of_bounds');
  assert.equal(decoder.decodeQrFromGrayscale(new Uint8Array(100), 50, 50).error, 'buffer_too_small');
  assert.equal(decoder.decodeQrFromRgba(new Uint8Array(100), 50, 50).error, 'buffer_too_small');
});

test('DOM hit-test decodes same-origin canvas/img and signals tainted cross-origin images', () => {
  const payload = 'https://dom.invalid/ok';
  const {mat, dim} = encodeQrMatrix(payload, {version: 2, ecLevel: 'M', mask: 2});
  const {rgba, width, height} = renderMatrixToRgba(mat, dim, {scale: 4, quiet: 4});

  // 1. Same-origin <canvas>
  const sameOriginCanvas = {
    tagName: 'CANVAS',
    width,
    height,
    getBoundingClientRect: () => ({left: 40, top: 60, width: 132, height: 132}),
    getContext: () => ({
      getImageData: () => ({data: rgba, width, height}),
    }),
  };
  const docCanvas = {
    elementFromPoint: () => sameOriginCanvas,
  };
  const canvasRes = decoder.inspectImageAtPoint(80, 90, docCanvas, {});
  assert.equal(canvasRes.ok, true);
  assert.equal(canvasRes.tainted, false);
  assert.equal(canvasRes.payload, payload);
  assert.deepEqual({...canvasRes.rect}, {x: 40, y: 60, width: 132, height: 132});

  // 2. Same-origin <img> drawn onto detached offscreen canvas
  const sameOriginImg = {
    tagName: 'IMG',
    complete: true,
    naturalWidth: width,
    naturalHeight: height,
    getBoundingClientRect: () => ({left: 12, top: 24, width: 140, height: 140}),
  };
  const docImg = {
    elementFromPoint: () => sameOriginImg,
    createElement: (tag) => {
      assert.equal(tag, 'canvas');
      return {
        width: 0,
        height: 0,
        getContext: () => ({
          fillStyle: '',
          fillRect() {},
          drawImage() {},
          getImageData: () => ({data: rgba, width, height}),
        }),
      };
    },
  };
  const imgRes = decoder.inspectImageAtPoint(30, 40, docImg, {});
  assert.equal(imgRes.ok, true);
  assert.equal(imgRes.tainted, false);
  assert.equal(imgRes.payload, payload);

  // 3. Cross-origin tainted <img> throws SecurityError -> signals { tainted: true, rect }
  const taintedImg = {
    tagName: 'IMG',
    complete: true,
    naturalWidth: 200,
    naturalHeight: 200,
    getBoundingClientRect: () => ({left: 100, top: 150, width: 200, height: 200}),
  };
  const docTainted = {
    elementFromPoint: () => taintedImg,
    createElement: () => ({
      width: 0,
      height: 0,
      getContext: () => ({
        fillStyle: '',
        fillRect() {},
        drawImage() {},
        getImageData() {
          throw new Error('SecurityError: The canvas has been tainted by cross-origin data.');
        },
      }),
    }),
  };
  const taintedRes = decoder.inspectImageAtPoint(150, 200, docTainted, {});
  assert.equal(taintedRes.ok, false);
  assert.equal(taintedRes.tainted, true);
  assert.equal(taintedRes.reason, 'tainted_image');
  assert.deepEqual({...taintedRes.rect}, {x: 100, y: 150, width: 200, height: 200});
});
