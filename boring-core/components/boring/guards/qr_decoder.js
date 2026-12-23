// Copyright 2026 boring. BSD style license.
// Pure offline ISO/IEC 18004 QR Code decoder and bounded DOM image/canvas
// hit-tester for isolated-world execution.
//
// Security and privacy invariants:
//   - Zero network calls, zero external dependencies, zero DOM mutations.
//   - Strictly bounds pixel dimensions to <= 2048x2048 to prevent OOM/DoS.
//   - Never leaks global properties; evaluates to a frozen plain object.
//   - Gracefully signals cross-origin tainted <img>/<canvas> or <svg> elements
//     with `{ ok: false, tainted: true, rect }` so C++ falls back to
//     RenderWidgetHostView::CopyFromSurface.
(() => {
  'use strict';

  const MAX_DIMENSION = 2048;
  const MAX_CANVAS_READBACK = 1024;
  const MIN_QR_VERSION = 1;
  const MAX_QR_VERSION = 10;

  // Alignment pattern centers per QR version (1..10).
  const ALIGNMENT_CENTERS = [
    [],
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34],
    [6, 22, 38],
    [6, 24, 42],
    [6, 26, 46],
    [6, 28, 50],
  ];

  // ISO/IEC 18004 Table 9 metadata per version (1..10):
  // [totalCodewords, L_ecPerBlock, L_blocks, M_ecPerBlock, M_blocks,
  //  Q_ecPerBlock, Q_blocks, H_ecPerBlock, H_blocks]
  const VERSION_EC_TABLE = [
    null,
    [26, 7, 1, 10, 1, 13, 1, 17, 1],
    [44, 10, 1, 16, 1, 22, 1, 28, 1],
    [70, 15, 1, 26, 1, 18, 2, 22, 2],
    [100, 20, 1, 18, 2, 26, 2, 16, 4],
    [134, 26, 1, 24, 2, 18, 4, 22, 4],
    [172, 18, 2, 16, 4, 24, 4, 28, 4],
    [196, 20, 2, 18, 4, 18, 6, 26, 5],
    [242, 24, 2, 22, 4, 22, 6, 26, 6],
    [292, 30, 2, 22, 5, 20, 8, 24, 8],
    [346, 18, 4, 26, 5, 24, 8, 28, 8],
  ];

  // Format bits (2-bit EC code): 01=L(0), 00=M(1), 11=Q(2), 10=H(3).
  const EC_FORMAT_INDEX = [1, 0, 3, 2];
  const EC_NAMES = ['L', 'M', 'Q', 'H'];
  const ALPHANUMERIC_CHARS = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';

  // GF(256) lookup tables with primitive polynomial 0x11D.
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
    for (let i = 255; i < 512; i++) {
      GF_EXP[i] = GF_EXP[i - 255];
    }
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function gfDiv(a, b) {
    if (b === 0) return 0;
    if (a === 0) return 0;
    return GF_EXP[(GF_LOG[a] + 255 - GF_LOG[b]) % 255];
  }

  // Precompute all 32 valid masked 15-bit BCH(15,5) format codewords.
  const FORMAT_CODEWORDS = new Uint16Array(32);
  (() => {
    for (let d = 0; d < 32; d++) {
      let rem = d << 10;
      for (let bit = 14; bit >= 10; bit--) {
        if ((rem >> bit) & 1) {
          rem ^= 0x537 << (bit - 10);
        }
      }
      FORMAT_CODEWORDS[d] = ((d << 10) | rem) ^ 0x5412;
    }
  })();

  function popcount16(v) {
    let c = 0;
    let x = v & 0xffff;
    while (x) {
      x &= x - 1;
      c++;
    }
    return c;
  }

  function decodeFormatBits(rawBits) {
    let bestData = -1;
    let bestDist = 4;
    for (let d = 0; d < 32; d++) {
      const dist = popcount16(rawBits ^ FORMAT_CODEWORDS[d]);
      if (dist < bestDist) {
        bestDist = dist;
        bestData = d;
        if (dist === 0) break;
      }
    }
    if (bestData < 0 || bestDist > 3) return null;
    const ecCode = (bestData >> 3) & 3;
    const mask = bestData & 7;
    return {
      ecIndex: EC_FORMAT_INDEX[ecCode],
      mask,
      distance: bestDist,
    };
  }

  // Otsu global threshold with fallback to mean midpoint on bimodal grayscale.
  function computeOtsuThreshold(gray, len) {
    const hist = new Uint32Array(256);
    let minVal = 255;
    let maxVal = 0;
    for (let i = 0; i < len; i++) {
      const v = gray[i];
      hist[v]++;
      if (v < minVal) minVal = v;
      if (v > maxVal) maxVal = v;
    }
    if (maxVal - minVal < 16) {
      return -1;
    }
    let sum = 0;
    for (let t = 0; t < 256; t++) {
      sum += t * hist[t];
    }
    let sumB = 0;
    let wB = 0;
    let bestVar = -1;
    let threshold = (minVal + maxVal) >> 1;
    for (let t = minVal; t < maxVal; t++) {
      wB += hist[t];
      if (wB === 0) continue;
      const wF = len - wB;
      if (wF === 0) break;
      sumB += t * hist[t];
      const mB = sumB / wB;
      const mF = (sum - sumB) / wF;
      const diff = mB - mF;
      const between = wB * wF * diff * diff;
      if (between > bestVar) {
        bestVar = between;
        threshold = t;
      }
    }
    return threshold;
  }

  function binarizeGrayscale(gray, width, height, invert) {
    const len = width * height;
    const threshold = computeOtsuThreshold(gray, len);
    if (threshold < 0) return null;
    const bits = new Uint8Array(len);
    if (!invert) {
      for (let i = 0; i < len; i++) {
        bits[i] = gray[i] <= threshold ? 1 : 0;
      }
    } else {
      for (let i = 0; i < len; i++) {
        bits[i] = gray[i] > threshold ? 1 : 0;
      }
    }
    return bits;
  }

  function matchesFinderRatio(c0, c1, c2, c3, c4) {
    const total = c0 + c1 + c2 + c3 + c4;
    if (total < 7) return false;
    const unit = total / 7.0;
    const tol = Math.max(unit * 0.55, 0.55);
    return (
      Math.abs(c0 - unit) <= tol &&
      Math.abs(c1 - unit) <= tol &&
      Math.abs(c2 - 3.0 * unit) <= 3.0 * tol &&
      Math.abs(c3 - unit) <= tol &&
      Math.abs(c4 - unit) <= tol
    );
  }

  function crossCheckVertical(bits, width, height, startY, centerX, maxCount, origTotal) {
    const x = Math.floor(centerX);
    if (x < 0 || x >= width || startY < 0 || startY >= height) return null;
    if (bits[startY * width + x] !== 1) return null;

    let y = startY;
    let c2 = 0;
    while (y >= 0 && bits[y * width + x] === 1) {
      c2++;
      y--;
    }
    if (y < 0) return null;
    let c1 = 0;
    while (y >= 0 && bits[y * width + x] === 0 && c1 <= maxCount) {
      c1++;
      y--;
    }
    if (c1 === 0 || c1 > maxCount || y < 0) return null;
    let c0 = 0;
    while (y >= 0 && bits[y * width + x] === 1 && c0 <= maxCount) {
      c0++;
      y--;
    }
    if (c0 === 0 || c0 > maxCount) return null;

    y = startY + 1;
    while (y < height && bits[y * width + x] === 1) {
      c2++;
      y++;
    }
    if (y >= height) return null;
    let c3 = 0;
    while (y < height && bits[y * width + x] === 0 && c3 <= maxCount) {
      c3++;
      y++;
    }
    if (c3 === 0 || c3 > maxCount || y >= height) return null;
    let c4 = 0;
    while (y < height && bits[y * width + x] === 1 && c4 <= maxCount) {
      c4++;
      y++;
    }
    if (c4 === 0 || c4 > maxCount) return null;

    const total = c0 + c1 + c2 + c3 + c4;
    if (Math.abs(total - origTotal) * 5 >= 2 * origTotal) return null;
    if (!matchesFinderRatio(c0, c1, c2, c3, c4)) return null;
    return {
      centerY: y - c4 - c3 - c2 / 2.0,
      total,
    };
  }

  function crossCheckHorizontal(bits, width, height, startX, centerY, maxCount, origTotal) {
    const y = Math.floor(centerY);
    if (y < 0 || y >= height || startX < 0 || startX >= width) return null;
    const rowOff = y * width;
    if (bits[rowOff + startX] !== 1) return null;

    let x = startX;
    let c2 = 0;
    while (x >= 0 && bits[rowOff + x] === 1) {
      c2++;
      x--;
    }
    if (x < 0) return null;
    let c1 = 0;
    while (x >= 0 && bits[rowOff + x] === 0 && c1 <= maxCount) {
      c1++;
      x--;
    }
    if (c1 === 0 || c1 > maxCount || x < 0) return null;
    let c0 = 0;
    while (x >= 0 && bits[rowOff + x] === 1 && c0 <= maxCount) {
      c0++;
      x--;
    }
    if (c0 === 0 || c0 > maxCount) return null;

    x = startX + 1;
    while (x < width && bits[rowOff + x] === 1) {
      c2++;
      x++;
    }
    if (x >= width) return null;
    let c3 = 0;
    while (x < width && bits[rowOff + x] === 0 && c3 <= maxCount) {
      c3++;
      x++;
    }
    if (c3 === 0 || c3 > maxCount || x >= width) return null;
    let c4 = 0;
    while (x < width && bits[rowOff + x] === 1 && c4 <= maxCount) {
      c4++;
      x++;
    }
    if (c4 === 0 || c4 > maxCount) return null;

    const total = c0 + c1 + c2 + c3 + c4;
    if (Math.abs(total - origTotal) * 5 >= 2 * origTotal) return null;
    if (!matchesFinderRatio(c0, c1, c2, c3, c4)) return null;
    return {
      centerX: x - c4 - c3 - c2 / 2.0,
      total,
    };
  }

  function findFinderPatterns(bits, width, height) {
    const clusters = [];
    const step = height > 420 ? Math.max(1, Math.floor(height / 320)) : 1;

    function addCandidate(cx, cy, modSize) {
      for (let i = 0; i < clusters.length; i++) {
        const cl = clusters[i];
        const distLimit = Math.max(cl.modSize * 1.6, 2.5);
        if (
          Math.abs(cl.x - cx) <= distLimit &&
          Math.abs(cl.y - cy) <= distLimit &&
          Math.abs(cl.modSize - modSize) <= Math.max(cl.modSize * 0.5, 1.0)
        ) {
          const n = cl.count + 1;
          cl.x = (cl.x * cl.count + cx) / n;
          cl.y = (cl.y * cl.count + cy) / n;
          cl.modSize = (cl.modSize * cl.count + modSize) / n;
          cl.count = n;
          return;
        }
      }
      if (clusters.length < 64) {
        clusters.push({x: cx, y: cy, modSize, count: 1});
      }
    }

    function checkSegment(counts, endX, y) {
      if (!matchesFinderRatio(counts[0], counts[1], counts[2], counts[3], counts[4])) {
        return;
      }
      const total = counts[0] + counts[1] + counts[2] + counts[3] + counts[4];
      const cx0 = endX - counts[4] - counts[3] - counts[2] / 2.0;
      const maxCount = Math.ceil(counts[2] * 1.5);
      const vCheck = crossCheckVertical(bits, width, height, y, cx0, maxCount, total);
      if (!vCheck) return;
      const hCheck = crossCheckHorizontal(
          bits, width, height, Math.floor(cx0), vCheck.centerY, maxCount, vCheck.total);
      if (!hCheck) return;
      const modSize = (total + vCheck.total + hCheck.total) / 21.0;
      addCandidate(hCheck.centerX, vCheck.centerY, modSize);
    }

    for (let y = 0; y < height; y += step) {
      const rowOff = y * width;
      const counts = [0, 0, 0, 0, 0];
      let state = 0;
      for (let x = 0; x < width; x++) {
        if (bits[rowOff + x] === 1) {
          if ((state & 1) === 1) {
            state++;
          }
          counts[state]++;
        } else {
          if ((state & 1) === 0) {
            if (state === 4) {
              checkSegment(counts, x, y);
              counts[0] = counts[2];
              counts[1] = counts[3];
              counts[2] = counts[4];
              counts[3] = 1;
              counts[4] = 0;
              state = 3;
            } else {
              state++;
              counts[state]++;
            }
          } else {
            counts[state]++;
          }
        }
      }
      if (state === 4) {
        checkSegment(counts, width, y);
      }
    }

    clusters.sort((a, b) => b.count - a.count);
    return clusters;
  }

  function dist2D(a, b) {
    return Math.hypot(a.x - b.x, a.y - b.y);
  }

  function selectFinderTriples(clusters) {
    const top = clusters.slice(0, Math.min(clusters.length, 10));
    const triples = [];
    for (let i = 0; i < top.length; i++) {
      for (let j = i + 1; j < top.length; j++) {
        for (let k = j + 1; k < top.length; k++) {
          const pts = [top[i], top[j], top[k]];
          const d01 = dist2D(pts[0], pts[1]);
          const d12 = dist2D(pts[1], pts[2]);
          const d20 = dist2D(pts[2], pts[0]);
          const minD = Math.min(d01, d12, d20);
          if (minD < 10) continue;

          // Identify hypotenuse (opposite the top-left right-angle vertex).
          let tl, pA, pB, leg1, leg2, hyp;
          if (d12 >= d01 && d12 >= d20) {
            tl = pts[0]; pA = pts[1]; pB = pts[2]; leg1 = d01; leg2 = d20; hyp = d12;
          } else if (d20 >= d01 && d20 >= d12) {
            tl = pts[1]; pA = pts[0]; pB = pts[2]; leg1 = d01; leg2 = d12; hyp = d20;
          } else {
            tl = pts[2]; pA = pts[0]; pB = pts[1]; leg1 = d20; leg2 = d12; hyp = d01;
          }

          const legRatio = Math.max(leg1, leg2) / Math.max(1e-6, Math.min(leg1, leg2));
          if (legRatio > 1.25) continue;
          const expectedHyp = Math.hypot(leg1, leg2);
          const hypErr = Math.abs(hyp - expectedHyp) / expectedHyp;
          if (hypErr > 0.18) continue;

          const avgMod = (tl.modSize + pA.modSize + pB.modSize) / 3.0;
          const maxModDiff = Math.max(
              Math.abs(tl.modSize - avgMod),
              Math.abs(pA.modSize - avgMod),
              Math.abs(pB.modSize - avgMod));
          if (maxModDiff > Math.max(avgMod * 0.45, 1.0)) continue;

          // Orient TR and BL using 2D cross product in screen coords (+x right, +y down):
          // (TR - TL) x (BL - TL) > 0.
          const cross = (pA.x - tl.x) * (pB.y - tl.y) - (pA.y - tl.y) * (pB.x - tl.x);
          const tr = cross > 0 ? pA : pB;
          const bl = cross > 0 ? pB : pA;
          const score = hypErr + (legRatio - 1.0) - 0.001 * (tl.count + tr.count + bl.count);
          triples.push({tl, tr, bl, modSize: avgMod, score});
        }
      }
    }
    triples.sort((a, b) => a.score - b.score);
    return triples;
  }

  function buildFunctionMask(version) {
    const dim = 17 + 4 * version;
    const fn = new Uint8Array(dim * dim);

    function markRect(r0, c0, h, w) {
      for (let r = r0; r < r0 + h; r++) {
        if (r < 0 || r >= dim) continue;
        for (let c = c0; c < c0 + w; c++) {
          if (c < 0 || c >= dim) continue;
          fn[r * dim + c] = 1;
        }
      }
    }

    // Finder patterns + separators + format strips.
    markRect(0, 0, 9, 9);
    markRect(0, dim - 8, 9, 8);
    markRect(dim - 8, 0, 8, 9);

    // Timing patterns.
    for (let i = 0; i < dim; i++) {
      fn[6 * dim + i] = 1;
      fn[i * dim + 6] = 1;
    }

    // Alignment patterns.
    const centers = ALIGNMENT_CENTERS[version];
    for (let i = 0; i < centers.length; i++) {
      for (let j = 0; j < centers.length; j++) {
        const cr = centers[i];
        const cc = centers[j];
        if ((cr < 9 && cc < 9) || (cr < 9 && cc >= dim - 8) || (cr >= dim - 8 && cc < 9)) {
          continue;
        }
        markRect(cr - 2, cc - 2, 5, 5);
      }
    }

    // Version info blocks for V >= 7.
    if (version >= 7) {
      markRect(0, dim - 11, 6, 3);
      markRect(dim - 11, 0, 3, 6);
    }

    return fn;
  }

  function maskBit(mask, r, c) {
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

  function rsCorrectBlock(codewords, ecCount) {
    const n = codewords.length;
    const syndromes = new Uint8Array(ecCount);
    let hasError = false;
    for (let i = 0; i < ecCount; i++) {
      const alphaI = GF_EXP[i];
      let s = 0;
      for (let j = 0; j < n; j++) {
        s = gfMul(s, alphaI) ^ codewords[j];
      }
      syndromes[i] = s;
      if (s !== 0) hasError = true;
    }
    if (!hasError) return true;

    // Berlekamp-Massey algorithm over GF(256).
    let C = new Uint8Array(ecCount + 1);
    let B = new Uint8Array(ecCount + 1);
    C[0] = 1;
    B[0] = 1;
    let L = 0;
    let m = 1;
    let b = 1;

    for (let k = 0; k < ecCount; k++) {
      let d = syndromes[k];
      for (let i = 1; i <= L; i++) {
        d ^= gfMul(C[i], syndromes[k - i]);
      }
      if (d === 0) {
        m++;
      } else {
        const T = C.slice();
        const coef = gfDiv(d, b);
        for (let i = 0; i + m <= ecCount; i++) {
          if (B[i] !== 0) {
            C[i + m] ^= gfMul(coef, B[i]);
          }
        }
        if (2 * L <= k) {
          L = k + 1 - L;
          B = T;
          b = d;
          m = 1;
        } else {
          m++;
        }
      }
    }

    if (L === 0 || L * 2 > ecCount) return false;

    // Chien search for roots alpha^(-exp) of C(x).
    const errorExps = [];
    for (let exp = 0; exp < n; exp++) {
      const xInv = GF_EXP[(255 - exp) % 255];
      let evalVal = C[0];
      let xPow = 1;
      for (let i = 1; i <= L; i++) {
        xPow = gfMul(xPow, xInv);
        evalVal ^= gfMul(C[i], xPow);
      }
      if (evalVal === 0) {
        errorExps.push(exp);
      }
    }
    if (errorExps.length !== L) return false;

    // Error evaluator polynomial Omega(x) = S(x) * C(x) mod x^ecCount.
    const omega = new Uint8Array(ecCount);
    for (let i = 0; i < ecCount; i++) {
      let val = 0;
      for (let j = 0; j <= L && j <= i; j++) {
        val ^= gfMul(C[j], syndromes[i - j]);
      }
      omega[i] = val;
    }

    // Forney algorithm for generator roots alpha^0 .. alpha^(ecCount-1).
    for (let idx = 0; idx < errorExps.length; idx++) {
      const exp = errorExps[idx];
      const xVal = GF_EXP[exp % 255];
      const xInv = GF_EXP[(255 - exp) % 255];

      let num = 0;
      let xPow = 1;
      for (let i = 0; i < ecCount; i++) {
        num ^= gfMul(omega[i], xPow);
        xPow = gfMul(xPow, xInv);
      }

      // Formal derivative C'(x) in GF(2^8): odd terms only.
      let denom = 0;
      let xInvSq = gfMul(xInv, xInv);
      let oddPow = 1;
      for (let i = 1; i <= L; i += 2) {
        denom ^= gfMul(C[i], oddPow);
        oddPow = gfMul(oddPow, xInvSq);
      }
      if (denom === 0) return false;

      const mag = gfMul(xVal, gfDiv(num, denom));
      codewords[n - 1 - exp] ^= mag;
    }

    // Re-verify all syndromes are zero after correction.
    for (let i = 0; i < ecCount; i++) {
      const alphaI = GF_EXP[i];
      let s = 0;
      for (let j = 0; j < n; j++) {
        s = gfMul(s, alphaI) ^ codewords[j];
      }
      if (s !== 0) return false;
    }
    return true;
  }

  function decodeDataBytes(dataBytes, version) {
    const totalBits = dataBytes.length * 8;
    let bitPos = 0;

    function readBits(n) {
      if (n < 0 || bitPos + n > totalBits) return -1;
      let val = 0;
      for (let i = 0; i < n; i++) {
        const byteIdx = bitPos >> 3;
        const bitIdx = 7 - (bitPos & 7);
        val = (val << 1) | ((dataBytes[byteIdx] >> bitIdx) & 1);
        bitPos++;
      }
      return val;
    }

    const outBytes = [];
    const modesSeen = [];
    let segments = 0;

    while (bitPos + 4 <= totalBits) {
      const mode = readBits(4);
      if (mode < 0) return null;
      if (mode === 0) break;  // Terminator.
      segments++;
      if (segments > 64) return null;

      if (mode === 1) {
        // Numeric mode.
        modesSeen.push('numeric');
        const countBits = version <= 9 ? 10 : 12;
        const count = readBits(countBits);
        if (count < 0) return null;
        let rem = count;
        while (rem >= 3) {
          const v = readBits(10);
          if (v < 0 || v >= 1000) return null;
          outBytes.push(48 + Math.floor(v / 100), 48 + Math.floor((v % 100) / 10), 48 + (v % 10));
          rem -= 3;
        }
        if (rem === 2) {
          const v = readBits(7);
          if (v < 0 || v >= 100) return null;
          outBytes.push(48 + Math.floor(v / 10), 48 + (v % 10));
        } else if (rem === 1) {
          const v = readBits(4);
          if (v < 0 || v >= 10) return null;
          outBytes.push(48 + v);
        }
      } else if (mode === 2) {
        // Alphanumeric mode.
        modesSeen.push('alphanumeric');
        const countBits = version <= 9 ? 9 : 11;
        const count = readBits(countBits);
        if (count < 0) return null;
        let rem = count;
        while (rem >= 2) {
          const v = readBits(11);
          if (v < 0 || v >= 45 * 45) return null;
          const c1 = Math.floor(v / 45);
          const c2 = v % 45;
          outBytes.push(ALPHANUMERIC_CHARS.charCodeAt(c1), ALPHANUMERIC_CHARS.charCodeAt(c2));
          rem -= 2;
        }
        if (rem === 1) {
          const v = readBits(6);
          if (v < 0 || v >= 45) return null;
          outBytes.push(ALPHANUMERIC_CHARS.charCodeAt(v));
        }
      } else if (mode === 4) {
        // Byte mode (UTF-8 / ISO-8859-1).
        modesSeen.push('byte');
        const countBits = version <= 9 ? 8 : 16;
        const count = readBits(countBits);
        if (count < 0) return null;
        for (let i = 0; i < count; i++) {
          const b = readBits(8);
          if (b < 0) return null;
          outBytes.push(b);
        }
      } else if (mode === 7) {
        // ECI header: read assignment number and continue to next segment.
        const first = readBits(8);
        if (first < 0) return null;
        if ((first & 0x80) !== 0) {
          if ((first & 0xc0) === 0x80) {
            if (readBits(8) < 0) return null;
          } else if ((first & 0xe0) === 0xc0) {
            if (readBits(16) < 0) return null;
          } else {
            return null;
          }
        }
      } else {
        return null;
      }
    }

    if (outBytes.length === 0) return null;
    const buf = Uint8Array.from(outBytes);
    let text = '';
    if (typeof TextDecoder === 'function') {
      try {
        text = new TextDecoder('utf-8', {fatal: true}).decode(buf);
      } catch (_e) {
        for (let i = 0; i < buf.length; i++) {
          text += String.fromCharCode(buf[i]);
        }
      }
    } else {
      for (let i = 0; i < buf.length; i++) {
        text += String.fromCharCode(buf[i]);
      }
    }
    return {
      payload: text,
      mode: modesSeen.length === 1 ? modesSeen[0] : (modesSeen[0] || 'byte'),
    };
  }

  function decodeMatrix(matrix, version) {
    const dim = 17 + 4 * version;
    const spec = VERSION_EC_TABLE[version];
    if (!spec) return null;

    // Read primary format copy around top-left finder.
    let fmt1 = 0;
    const pCoords = [
      [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
      [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
    ];
    for (let i = 0; i < 15; i++) {
      fmt1 = (fmt1 << 1) | matrix[pCoords[i][0] * dim + pCoords[i][1]];
    }
    // Read secondary format copy around bottom-left and top-right finders.
    let fmt2 = 0;
    for (let i = 0; i < 7; i++) {
      fmt2 = (fmt2 << 1) | matrix[(dim - 1 - i) * dim + 8];
    }
    for (let i = 0; i < 8; i++) {
      fmt2 = (fmt2 << 1) | matrix[8 * dim + (dim - 8 + i)];
    }

    const d1 = decodeFormatBits(fmt1);
    const d2 = decodeFormatBits(fmt2);
    let fmt = null;
    if (d1 && d2) {
      fmt = d1.distance <= d2.distance ? d1 : d2;
    } else {
      fmt = d1 || d2;
    }
    if (!fmt) return null;

    const totalCw = spec[0];
    const ecPerBlock = spec[1 + fmt.ecIndex * 2];
    const numBlocks = spec[2 + fmt.ecIndex * 2];
    const fnMask = buildFunctionMask(version);

    // Extract raw codewords in standard zigzag order.
    const rawCodewords = new Uint8Array(totalCw);
    let cwIdx = 0;
    let curByte = 0;
    let bitCount = 0;
    let upward = true;

    for (let rightCol = dim - 1; rightCol >= 1; rightCol -= 2) {
      if (rightCol === 6) rightCol = 5;
      for (let vert = 0; vert < dim; vert++) {
        const r = upward ? (dim - 1 - vert) : vert;
        for (let dx = 0; dx < 2; dx++) {
          const c = rightCol - dx;
          const idx = r * dim + c;
          if (fnMask[idx]) continue;
          let bit = matrix[idx];
          if (maskBit(fmt.mask, r, c)) bit ^= 1;
          curByte = (curByte << 1) | bit;
          bitCount++;
          if (bitCount === 8) {
            if (cwIdx < totalCw) {
              rawCodewords[cwIdx++] = curByte;
            }
            curByte = 0;
            bitCount = 0;
          }
        }
      }
      upward = !upward;
    }
    if (cwIdx < totalCw) return null;

    // De-interleave blocks.
    const longBlocks = totalCw % numBlocks;
    const shortBlocks = numBlocks - longBlocks;
    const shortTotal = Math.floor(totalCw / numBlocks);
    const shortData = shortTotal - ecPerBlock;

    const blocks = [];
    for (let b = 0; b < numBlocks; b++) {
      const len = b < shortBlocks ? shortTotal : shortTotal + 1;
      blocks.push({
        cw: new Uint8Array(len),
        dataLen: len - ecPerBlock,
      });
    }

    let pos = 0;
    for (let i = 0; i < shortData; i++) {
      for (let b = 0; b < numBlocks; b++) {
        blocks[b].cw[i] = rawCodewords[pos++];
      }
    }
    for (let b = shortBlocks; b < numBlocks; b++) {
      blocks[b].cw[shortData] = rawCodewords[pos++];
    }
    for (let i = 0; i < ecPerBlock; i++) {
      for (let b = 0; b < numBlocks; b++) {
        blocks[b].cw[blocks[b].dataLen + i] = rawCodewords[pos++];
      }
    }

    // Reed-Solomon error correction per block.
    const dataStream = [];
    for (let b = 0; b < numBlocks; b++) {
      if (!rsCorrectBlock(blocks[b].cw, ecPerBlock)) {
        return null;
      }
      for (let i = 0; i < blocks[b].dataLen; i++) {
        dataStream.push(blocks[b].cw[i]);
      }
    }

    const parsed = decodeDataBytes(Uint8Array.from(dataStream), version);
    if (!parsed) return null;

    return {
      ok: true,
      payload: parsed.payload,
      version,
      ecLevel: EC_NAMES[fmt.ecIndex],
      mode: parsed.mode,
    };
  }

  function sampleAndDecode(bits, width, height, triple) {
    const d1 = dist2D(triple.tl, triple.tr);
    const d2 = dist2D(triple.tl, triple.bl);
    const estDim = Math.round(((d1 + d2) / (2.0 * triple.modSize)) + 7.0);
    const estVersion = Math.max(
        MIN_QR_VERSION, Math.min(MAX_QR_VERSION, Math.round((estDim - 17) / 4)));

    const candidateVersions = [estVersion];
    if (estVersion - 1 >= MIN_QR_VERSION) candidateVersions.push(estVersion - 1);
    if (estVersion + 1 <= MAX_QR_VERSION) candidateVersions.push(estVersion + 1);

    for (let vi = 0; vi < candidateVersions.length; vi++) {
      const version = candidateVersions[vi];
      const dim = 17 + 4 * version;
      const span = dim - 7;
      const vxX = (triple.tr.x - triple.tl.x) / span;
      const vxY = (triple.tr.y - triple.tl.y) / span;
      const vyX = (triple.bl.x - triple.tl.x) / span;
      const vyY = (triple.bl.y - triple.tl.y) / span;

      const matrix = new Uint8Array(dim * dim);
      let validBounds = true;
      for (let r = 0; r < dim; r++) {
        const dr = r - 3;
        for (let c = 0; c < dim; c++) {
          const dc = c - 3;
          const sx = Math.floor(triple.tl.x + dc * vxX + dr * vyX);
          const sy = Math.floor(triple.tl.y + dc * vxY + dr * vyY);
          if (sx < 0 || sx >= width || sy < 0 || sy >= height) {
            validBounds = false;
            break;
          }
          matrix[r * dim + c] = bits[sy * width + sx];
        }
        if (!validBounds) break;
      }
      if (!validBounds) continue;

      const decoded = decodeMatrix(matrix, version);
      if (decoded) return decoded;
    }
    return null;
  }

  function decodeQrFromGrayscale(gray, width, height) {
    if (!gray || !Number.isInteger(width) || !Number.isInteger(height)) {
      return {ok: false, error: 'invalid_arguments'};
    }
    if (width < 21 || height < 21 || width > MAX_DIMENSION || height > MAX_DIMENSION) {
      return {ok: false, error: 'dimension_out_of_bounds'};
    }
    const expected = width * height;
    if (gray.length < expected) {
      return {ok: false, error: 'buffer_too_small'};
    }

    for (let invert = 0; invert < 2; invert++) {
      const bits = binarizeGrayscale(gray, width, height, invert === 1);
      if (!bits) continue;
      const clusters = findFinderPatterns(bits, width, height);
      if (clusters.length < 3) continue;
      const triples = selectFinderTriples(clusters);
      const maxTriples = Math.min(triples.length, 6);
      for (let t = 0; t < maxTriples; t++) {
        const decoded = sampleAndDecode(bits, width, height, triples[t]);
        if (decoded) return decoded;
      }
    }
    return {ok: false, error: 'no_qr_found'};
  }

  function decodeQrFromRgba(rgba, width, height) {
    if (!rgba || !Number.isInteger(width) || !Number.isInteger(height)) {
      return {ok: false, error: 'invalid_arguments'};
    }
    if (width < 21 || height < 21 || width > MAX_DIMENSION || height > MAX_DIMENSION) {
      return {ok: false, error: 'dimension_out_of_bounds'};
    }
    const pixelCount = width * height;
    if (rgba.length < pixelCount * 4) {
      return {ok: false, error: 'buffer_too_small'};
    }
    const gray = new Uint8Array(pixelCount);
    for (let i = 0, p = 0; i < pixelCount; i++, p += 4) {
      const a = rgba[p + 3];
      // Composite transparent QR PNGs over a white paper background.
      const r = a === 255 ? rgba[p] : ((rgba[p] * a + 255 * (255 - a)) / 255);
      const g = a === 255 ? rgba[p + 1] : ((rgba[p + 1] * a + 255 * (255 - a)) / 255);
      const b = a === 255 ? rgba[p + 2] : ((rgba[p + 2] * a + 255 * (255 - a)) / 255);
      gray[i] = Math.round(0.299 * r + 0.587 * g + 0.114 * b);
    }
    return decodeQrFromGrayscale(gray, width, height);
  }

  function clampRect(rawRect) {
    if (!rawRect) return {x: 0, y: 0, width: 0, height: 0};
    const x = Number.isFinite(rawRect.left) ? Math.round(rawRect.left)
        : (Number.isFinite(rawRect.x) ? Math.round(rawRect.x) : 0);
    const y = Number.isFinite(rawRect.top) ? Math.round(rawRect.top)
        : (Number.isFinite(rawRect.y) ? Math.round(rawRect.y) : 0);
    const width = Number.isFinite(rawRect.width) ? Math.max(0, Math.round(rawRect.width)) : 0;
    const height = Number.isFinite(rawRect.height) ? Math.max(0, Math.round(rawRect.height)) : 0;
    return {x, y, width, height};
  }

  function findImageTarget(doc, x, y) {
    if (!doc) return null;
    const candidates = [];
    if (typeof doc.elementsFromPoint === 'function') {
      const list = doc.elementsFromPoint(x, y);
      if (list && list.length) {
        for (let i = 0; i < Math.min(list.length, 12); i++) {
          candidates.push(list[i]);
        }
      }
    }
    if (candidates.length === 0 && typeof doc.elementFromPoint === 'function') {
      const el = doc.elementFromPoint(x, y);
      if (el) candidates.push(el);
    }
    for (let i = 0; i < candidates.length; i++) {
      let cur = candidates[i];
      for (let depth = 0; cur && depth < 4; depth++) {
        const tag = String(cur.tagName || '').toUpperCase();
        if (tag === 'IMG' || tag === 'CANVAS' || tag === 'SVG') {
          return cur;
        }
        cur = cur.parentElement || null;
      }
    }
    return null;
  }

  function inspectImageAtPoint(x, y, doc, _win) {
    if (!doc || !Number.isFinite(x) || !Number.isFinite(y)) {
      return {ok: false, tainted: false, reason: 'invalid_point', rect: {x: 0, y: 0, width: 0, height: 0}};
    }
    const target = findImageTarget(doc, x, y);
    if (!target) {
      // No direct <img>/<canvas>/<svg> hit (e.g. CSS background image): ask C++
      // to fall back to CopyFromSurface around the right-click bounds.
      return {
        ok: false,
        tainted: true,
        reason: 'no_direct_image_element',
        rect: {x: Math.max(0, Math.round(x - 160)), y: Math.max(0, Math.round(y - 160)), width: 320, height: 320},
      };
    }

    const rect = typeof target.getBoundingClientRect === 'function'
        ? clampRect(target.getBoundingClientRect())
        : {x: Math.max(0, Math.round(x)), y: Math.max(0, Math.round(y)), width: 0, height: 0};
    const tag = String(target.tagName || '').toUpperCase();

    if (tag === 'SVG') {
      return {ok: false, tainted: true, reason: 'svg_element', rect};
    }

    if (tag === 'CANVAS') {
      const cw = Number(target.width) || 0;
      const ch = Number(target.height) || 0;
      if (cw < 21 || ch < 21) {
        return {ok: false, tainted: false, reason: 'canvas_too_small', rect};
      }
      let drawW = cw;
      let drawH = ch;
      let sourceCanvas = target;
      let readCtx = null;
      try {
        if (cw > MAX_CANVAS_READBACK || ch > MAX_CANVAS_READBACK) {
          const scale = Math.min(MAX_CANVAS_READBACK / cw, MAX_CANVAS_READBACK / ch);
          drawW = Math.max(21, Math.round(cw * scale));
          drawH = Math.max(21, Math.round(ch * scale));
          const off = doc.createElement('canvas');
          off.width = drawW;
          off.height = drawH;
          readCtx = off.getContext('2d', {willReadFrequently: true});
          if (!readCtx) return {ok: false, tainted: true, reason: 'no_2d_context', rect};
          readCtx.fillStyle = '#ffffff';
          readCtx.fillRect(0, 0, drawW, drawH);
          readCtx.drawImage(sourceCanvas, 0, 0, drawW, drawH);
        } else {
          readCtx = sourceCanvas.getContext('2d', {willReadFrequently: true});
          if (!readCtx) return {ok: false, tainted: true, reason: 'no_2d_context', rect};
        }
        const imgData = readCtx.getImageData(0, 0, drawW, drawH);
        const decoded = decodeQrFromRgba(imgData.data, drawW, drawH);
        if (decoded.ok) {
          return {
            ok: true,
            tainted: false,
            payload: decoded.payload,
            version: decoded.version,
            ecLevel: decoded.ecLevel,
            mode: decoded.mode,
            rect,
          };
        }
        return {ok: false, tainted: false, reason: decoded.error || 'no_qr_found', rect};
      } catch (_err) {
        return {ok: false, tainted: true, reason: 'tainted_canvas', rect};
      }
    }

    if (tag === 'IMG') {
      const nw = Number(target.naturalWidth) || Number(target.width) || 0;
      const nh = Number(target.naturalHeight) || Number(target.height) || 0;
      if (target.complete === false || nw < 21 || nh < 21) {
        return {ok: false, tainted: false, reason: 'image_not_ready', rect};
      }
      const scale = Math.min(1.0, MAX_CANVAS_READBACK / Math.max(nw, nh));
      const drawW = Math.max(21, Math.min(MAX_CANVAS_READBACK, Math.round(nw * scale)));
      const drawH = Math.max(21, Math.min(MAX_CANVAS_READBACK, Math.round(nh * scale)));
      try {
        const off = doc.createElement('canvas');
        off.width = drawW;
        off.height = drawH;
        const ctx = off.getContext('2d', {willReadFrequently: true});
        if (!ctx) return {ok: false, tainted: true, reason: 'no_2d_context', rect};
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, drawW, drawH);
        ctx.drawImage(target, 0, 0, drawW, drawH);
        const imgData = ctx.getImageData(0, 0, drawW, drawH);
        const decoded = decodeQrFromRgba(imgData.data, drawW, drawH);
        if (decoded.ok) {
          return {
            ok: true,
            tainted: false,
            payload: decoded.payload,
            version: decoded.version,
            ecLevel: decoded.ecLevel,
            mode: decoded.mode,
            rect,
          };
        }
        return {ok: false, tainted: false, reason: decoded.error || 'no_qr_found', rect};
      } catch (_err) {
        return {ok: false, tainted: true, reason: 'tainted_image', rect};
      }
    }

    return {ok: false, tainted: true, reason: 'unsupported_element', rect};
  }

  return Object.freeze({
    MAX_DIMENSION,
    decodeQrFromGrayscale,
    decodeQrFromRgba,
    inspectImageAtPoint,
  });
})();
