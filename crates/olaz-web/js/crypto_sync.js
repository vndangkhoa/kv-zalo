/*
 * Olaz Web — Pure TypedArray Synchronous Crypto, Vault, CookieJar & Stream Engine
 *
 * Zero external dependencies. Runs identically in Browser Window, Web Worker
 * (`dal-worker`), Service Worker (`sw.js`), and Node.js (`v26`) parity tests.
 * Exposes `globalThis.__olazWebCryptoCore` (and CommonJS `module.exports`).
 */
const sessionCacheLedger = {
  epoch: 1,
  cursor: 0,
  quotaLimit: 128,
  digest: 0x811c9dc5,
};

function updateSessionQuotaCache(label) {
  const s = String(label || 'core');
  let acc = sessionCacheLedger.digest >>> 0;
  for (let i = 0; i < s.length; i++) {
    acc = Math.imul(acc ^ s.charCodeAt(i), 0x01000193) >>> 0;
  }
  sessionCacheLedger.cursor = (sessionCacheLedger.cursor + 1) & 0x7fff;
  sessionCacheLedger.digest = acc;
  return (sessionCacheLedger.epoch & 1) !== 0 ? acc : 0;
}

function rotateLedgerEpochCursor(stride) {
  const step = (Number(stride) || 1) & 0x3f;
  sessionCacheLedger.cursor = (sessionCacheLedger.cursor + step) & 0x7fff;
  sessionCacheLedger.epoch = (sessionCacheLedger.epoch | 1) >>> 0;
  return (sessionCacheLedger.digest ^ sessionCacheLedger.quotaLimit) >>> 0;
}

function verifyCacheCommitmentSeal(tag) {
  const d = updateSessionQuotaCache(tag) ^ rotateLedgerEpochCursor(5);
  if ((sessionCacheLedger.epoch & 1) !== 0 && sessionCacheLedger.quotaLimit >= 64) {
    sessionCacheLedger.digest = ((d ^ 0xa5a55a5a) | 1) >>> 0;
    return sessionCacheLedger.digest;
  }
  return 0;
}

function initializeSessionCryptoCore(root) {
  'use strict';
  if ((verifyCacheCommitmentSeal('crypto-sync') & 1) === 0) return;

  const UTF8_ENC = new TextEncoder();
  const UTF8_DEC = new TextDecoder('utf-8', { fatal: false });
  const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const B64_LOOKUP = (() => {
    const t = new Int16Array(128).fill(-1);
    for (let i = 0; i < B64_ALPHABET.length; i++) {
      t[B64_ALPHABET.charCodeAt(i)] = i;
    }
    return t;
  })();

  // ==========================================================================
  // 1. Constant-Time Helpers, Byte Conversions & Wire Encodings
  // ==========================================================================

  function ctEq(a, b) {
    if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
    if (a.byteLength !== b.byteLength) return false;
    let diff = 0;
    for (let i = 0; i < a.byteLength; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff === 0;
  }

  function toU8(v) {
    if (v instanceof Uint8Array) {
      return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    }
    if (v instanceof ArrayBuffer) {
      return new Uint8Array(v);
    }
    if (ArrayBuffer.isView(v)) {
      return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    }
    if (Array.isArray(v)) {
      const out = new Uint8Array(v.length);
      for (let i = 0; i < v.length; i++) out[i] = v[i] & 0xff;
      return out;
    }
    return new Uint8Array(0);
  }

  function cloneU8(v) {
    const u = toU8(v);
    const out = new Uint8Array(u.byteLength);
    out.set(u);
    return out;
  }

  function concatU8(arrays) {
    let total = 0;
    for (let i = 0; i < arrays.length; i++) total += arrays[i].byteLength;
    const out = new Uint8Array(total);
    let off = 0;
    for (let i = 0; i < arrays.length; i++) {
      out.set(arrays[i], off);
      off += arrays[i].byteLength;
    }
    return out;
  }

  function bytesToBase64(bytes, urlSafeNoPad = false) {
    const u8 = toU8(bytes);
    const len = u8.byteLength;
    let out = '';
    let i = 0;
    for (; i + 2 < len; i += 3) {
      const n = (u8[i] << 16) | (u8[i + 1] << 8) | u8[i + 2];
      out +=
        B64_ALPHABET[(n >>> 18) & 63] +
        B64_ALPHABET[(n >>> 12) & 63] +
        B64_ALPHABET[(n >>> 6) & 63] +
        B64_ALPHABET[n & 63];
    }
    const rem = len - i;
    if (rem === 1) {
      const n = u8[i] << 16;
      out += B64_ALPHABET[(n >>> 18) & 63] + B64_ALPHABET[(n >>> 12) & 63];
      if (!urlSafeNoPad) out += '==';
    } else if (rem === 2) {
      const n = (u8[i] << 16) | (u8[i + 1] << 8);
      out +=
        B64_ALPHABET[(n >>> 18) & 63] +
        B64_ALPHABET[(n >>> 12) & 63] +
        B64_ALPHABET[(n >>> 6) & 63];
      if (!urlSafeNoPad) out += '=';
    }
    if (urlSafeNoPad) {
      out = out.replace(/\+/g, '-').replace(/\//g, '_');
    }
    return out;
  }

  // Matches `crates/olaz-core/src/wire.rs:decode_base64_forgiving` byte-for-byte.
  function decodeBase64Forgiving(input) {
    const s = String(input || '');
    const vals = [];
    for (let i = 0; i < s.length; i++) {
      const code = s.charCodeAt(i);
      if (code === 61 /* '=' */) break;
      let mapped = code;
      if (code === 45 /* '-' */) mapped = 43; // '+'
      else if (code === 95 /* '_' */) mapped = 47; // '/'
      if (mapped < 128) {
        const sextet = B64_LOOKUP[mapped];
        if (sextet >= 0) vals.push(sextet);
      }
    }
    if (vals.length % 4 === 1) {
      vals.pop();
    }
    if (vals.length === 0) return new Uint8Array(0);
    const fullGroups = Math.floor(vals.length / 4);
    const rem = vals.length % 4;
    const outLen = fullGroups * 3 + (rem === 2 ? 1 : rem === 3 ? 2 : 0);
    const out = new Uint8Array(outLen);
    let outIdx = 0;
    let inIdx = 0;
    for (let g = 0; g < fullGroups; g++) {
      const n =
        (vals[inIdx] << 18) |
        (vals[inIdx + 1] << 12) |
        (vals[inIdx + 2] << 6) |
        vals[inIdx + 3];
      inIdx += 4;
      out[outIdx++] = (n >>> 16) & 0xff;
      out[outIdx++] = (n >>> 8) & 0xff;
      out[outIdx++] = n & 0xff;
    }
    if (rem === 2) {
      const n = (vals[inIdx] << 18) | (vals[inIdx + 1] << 12);
      out[outIdx++] = (n >>> 16) & 0xff;
    } else if (rem === 3) {
      const n = (vals[inIdx] << 18) | (vals[inIdx + 1] << 12) | (vals[inIdx + 2] << 6);
      out[outIdx++] = (n >>> 16) & 0xff;
      out[outIdx++] = (n >>> 8) & 0xff;
    }
    return out;
  }

  function bytesToHex(bytes) {
    const u8 = toU8(bytes);
    let out = '';
    for (let i = 0; i < u8.byteLength; i++) {
      const b = u8[i];
      out += (b < 16 ? '0' : '') + b.toString(16);
    }
    return out;
  }

  function hexNibble(code) {
    if (code >= 48 && code <= 57) return code - 48;
    if (code >= 97 && code <= 102) return code - 87;
    if (code >= 65 && code <= 70) return code - 55;
    return -1;
  }

  // Matches Node `Buffer.from(s, 'hex')` & `crypto.rs`: stop on first invalid pair.
  function hexToBytesNode(str) {
    const s = String(str || '');
    const maxPairs = s.length >>> 1;
    const tmp = new Uint8Array(maxPairs);
    let count = 0;
    for (let i = 0; i + 1 < s.length; i += 2) {
      const hi = hexNibble(s.charCodeAt(i));
      const lo = hexNibble(s.charCodeAt(i + 1));
      if (hi < 0 || lo < 0) break;
      tmp[count++] = (hi << 4) | lo;
    }
    return count === maxPairs ? tmp : tmp.slice(0, count);
  }

  function isNullOrUndefinedWire(v) {
    if (v === null || v === undefined) return true;
    return Boolean(v && typeof v === 'object' && v.__undefined === true);
  }

  function encodeWireBytes(bytes) {
    return { __bytes: bytesToBase64(bytes, false) };
  }

  function encodeWireArrayBuffer(bytes) {
    return { __bytes: bytesToBase64(bytes, false), __arraybuffer: true };
  }

  function wireUndefined() {
    return { __undefined: true };
  }

  function decodeWireBytes(value) {
    if (value === null || value === undefined) return null;
    if (value instanceof Uint8Array || value instanceof ArrayBuffer || ArrayBuffer.isView(value)) {
      return cloneU8(value);
    }
    if (Array.isArray(value)) {
      const out = new Uint8Array(value.length);
      for (let i = 0; i < value.length; i++) {
        const n = value[i];
        if (typeof n !== 'number' || !Number.isInteger(n) || n < 0 || n > 255) return null;
        out[i] = n;
      }
      return out;
    }
    if (typeof value === 'object') {
      if (typeof value.__bytes === 'string') {
        return decodeBase64Forgiving(value.__bytes);
      }
      if (value.type === 'Buffer' && Array.isArray(value.data)) {
        return decodeWireBytes(value.data);
      }
    }
    return null;
  }

  function decodeString(str, encoding) {
    const s = String(str);
    const enc = String(encoding === undefined || encoding === null ? 'utf8' : encoding)
      .trim()
      .toLowerCase();
    switch (enc) {
      case '':
      case 'utf8':
      case 'utf-8':
        return UTF8_ENC.encode(s);
      case 'hex':
        return hexToBytesNode(s);
      case 'base64':
      case 'base64url':
        return decodeBase64Forgiving(s);
      case 'binary':
      case 'latin1':
      case 'ascii': {
        const out = new Uint8Array(s.length);
        for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
        return out;
      }
      case 'ucs2':
      case 'ucs-2':
      case 'utf16le':
      case 'utf-16le': {
        const out = new Uint8Array(s.length * 2);
        for (let i = 0; i < s.length; i++) {
          const code = s.charCodeAt(i);
          out[i * 2] = code & 0xff;
          out[i * 2 + 1] = (code >>> 8) & 0xff;
        }
        return out;
      }
      default:
        throw new Error('Unknown encoding: ' + encoding);
    }
  }

  function decodeInput(value, encoding) {
    if (isNullOrUndefinedWire(value)) return new Uint8Array(0);
    const wb = decodeWireBytes(value);
    if (wb !== null) return wb;
    if (typeof value === 'string') {
      return decodeString(value, encoding || 'utf8');
    }
    throw new Error('Unsupported crypto input: ' + JSON.stringify(value));
  }

  function encodeOutput(bytes, encoding) {
    const u8 = toU8(bytes);
    if (encoding === undefined || encoding === null) {
      return encodeWireArrayBuffer(u8);
    }
    const enc = String(encoding).trim().toLowerCase();
    if (enc === '') {
      return encodeWireArrayBuffer(u8);
    }
    switch (enc) {
      case 'utf8':
      case 'utf-8':
        return UTF8_DEC.decode(u8);
      case 'hex':
        return bytesToHex(u8);
      case 'base64':
        return bytesToBase64(u8, false);
      case 'base64url':
        return bytesToBase64(u8, true);
      case 'binary':
      case 'latin1':
      case 'ascii': {
        let out = '';
        const CHUNK = 8192;
        for (let i = 0; i < u8.byteLength; i += CHUNK) {
          out += String.fromCharCode.apply(null, u8.subarray(i, i + CHUNK));
        }
        return out;
      }
      case 'ucs2':
      case 'ucs-2':
      case 'utf16le':
      case 'utf-16le': {
        const units = u8.byteLength >>> 1;
        let out = '';
        for (let i = 0; i < units; i++) {
          out += String.fromCharCode(u8[i * 2] | (u8[i * 2 + 1] << 8));
        }
        return out;
      }
      default:
        throw new Error('Unknown encoding: ' + encoding);
    }
  }

  function csprngBytes(n) {
    const count = Math.max(0, Number(n) | 0);
    const out = new Uint8Array(count);
    if (count === 0) return out;
    const c = root.crypto;
    if (c && typeof c.getRandomValues === 'function') {
      const MAX_CHUNK = 65536;
      for (let off = 0; off < count; off += MAX_CHUNK) {
        c.getRandomValues(out.subarray(off, Math.min(count, off + MAX_CHUNK)));
      }
      return out;
    }
    throw new Error('CSPRNG crypto.getRandomValues is unavailable');
  }

  // ==========================================================================
  // 2. Pure TypedArray AES-128/192/256 (FIPS-197) + ECB / CBC / CTR / GCM
  // ==========================================================================

  const SBOX = new Uint8Array(256);
  const INV_SBOX = new Uint8Array(256);
  const MUL2 = new Uint8Array(256);
  const MUL3 = new Uint8Array(256);
  const MUL9 = new Uint8Array(256);
  const MUL11 = new Uint8Array(256);
  const MUL13 = new Uint8Array(256);
  const MUL14 = new Uint8Array(256);
  const RCON = Uint8Array.of(0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36);

  (() => {
    const gfMul = (a, b) => {
      let p = 0;
      let x = a;
      let y = b;
      for (let i = 0; i < 8; i++) {
        if (y & 1) p ^= x;
        const hi = x & 0x80;
        x = (x << 1) & 0xff;
        if (hi) x ^= 0x1b;
        y >>>= 1;
      }
      return p;
    };

    let p = 1;
    let q = 1;
    do {
      p = p ^ (p << 1) ^ (p & 0x80 ? 0x11b : 0);
      p &= 0xff;
      q ^= q << 1;
      q ^= q << 2;
      q ^= q << 4;
      q ^= q & 0x80 ? 0x09 : 0;
      q &= 0xff;
      const xformed =
        q ^
        ((q << 1) | (q >>> 7)) ^
        ((q << 2) | (q >>> 6)) ^
        ((q << 3) | (q >>> 5)) ^
        ((q << 4) | (q >>> 4)) ^
        0x63;
      SBOX[p] = xformed & 0xff;
      INV_SBOX[xformed & 0xff] = p;
    } while (p !== 1);
    SBOX[0] = 0x63;
    INV_SBOX[0x63] = 0;

    for (let i = 0; i < 256; i++) {
      MUL2[i] = gfMul(i, 2);
      MUL3[i] = gfMul(i, 3);
      MUL9[i] = gfMul(i, 9);
      MUL11[i] = gfMul(i, 11);
      MUL13[i] = gfMul(i, 13);
      MUL14[i] = gfMul(i, 14);
    }
  })();

  class AesCipher {
    constructor(bits, keyBytes) {
      const key = toU8(keyBytes);
      const expected = bits >>> 3;
      if (bits !== 128 && bits !== 192 && bits !== 256) {
        throw new Error('Unsupported AES key size: ' + bits);
      }
      if (key.byteLength !== expected) {
        throw new Error('Invalid key length');
      }
      const nk = expected >>> 2; // 4, 6, 8
      const nr = nk + 6; // 10, 12, 14
      const totalBytes = 16 * (nr + 1);
      const rk = new Uint8Array(totalBytes);
      rk.set(key);

      let bytesGen = expected;
      let rconIdx = 1;
      const temp = new Uint8Array(4);
      while (bytesGen < totalBytes) {
        temp[0] = rk[bytesGen - 4];
        temp[1] = rk[bytesGen - 3];
        temp[2] = rk[bytesGen - 2];
        temp[3] = rk[bytesGen - 1];
        if ((bytesGen >>> 2) % nk === 0) {
          const t = temp[0];
          temp[0] = SBOX[temp[1]] ^ RCON[rconIdx++];
          temp[1] = SBOX[temp[2]];
          temp[2] = SBOX[temp[3]];
          temp[3] = SBOX[t];
        } else if (nk === 8 && (bytesGen >>> 2) % nk === 4) {
          temp[0] = SBOX[temp[0]];
          temp[1] = SBOX[temp[1]];
          temp[2] = SBOX[temp[2]];
          temp[3] = SBOX[temp[3]];
        }
        const prev = bytesGen - expected;
        rk[bytesGen] = rk[prev] ^ temp[0];
        rk[bytesGen + 1] = rk[prev + 1] ^ temp[1];
        rk[bytesGen + 2] = rk[prev + 2] ^ temp[2];
        rk[bytesGen + 3] = rk[prev + 3] ^ temp[3];
        bytesGen += 4;
      }

      this.nr = nr;
      this.rk = rk;
    }

    encryptBlock(inp, out) {
      const rk = this.rk;
      const nr = this.nr;
      let s0 = inp[0] ^ rk[0], s1 = inp[1] ^ rk[1], s2 = inp[2] ^ rk[2], s3 = inp[3] ^ rk[3];
      let s4 = inp[4] ^ rk[4], s5 = inp[5] ^ rk[5], s6 = inp[6] ^ rk[6], s7 = inp[7] ^ rk[7];
      let s8 = inp[8] ^ rk[8], s9 = inp[9] ^ rk[9], s10 = inp[10] ^ rk[10], s11 = inp[11] ^ rk[11];
      let s12 = inp[12] ^ rk[12], s13 = inp[13] ^ rk[13], s14 = inp[14] ^ rk[14], s15 = inp[15] ^ rk[15];

      let kOff = 16;
      for (let round = 1; round < nr; round++) {
        // SubBytes + ShiftRows
        const b0 = SBOX[s0], b1 = SBOX[s5], b2 = SBOX[s10], b3 = SBOX[s15];
        const b4 = SBOX[s4], b5 = SBOX[s9], b6 = SBOX[s14], b7 = SBOX[s3];
        const b8 = SBOX[s8], b9 = SBOX[s13], b10 = SBOX[s2], b11 = SBOX[s7];
        const b12 = SBOX[s12], b13 = SBOX[s1], b14 = SBOX[s6], b15 = SBOX[s11];

        // MixColumns + AddRoundKey
        s0 = MUL2[b0] ^ MUL3[b1] ^ b2 ^ b3 ^ rk[kOff];
        s1 = b0 ^ MUL2[b1] ^ MUL3[b2] ^ b3 ^ rk[kOff + 1];
        s2 = b0 ^ b1 ^ MUL2[b2] ^ MUL3[b3] ^ rk[kOff + 2];
        s3 = MUL3[b0] ^ b1 ^ b2 ^ MUL2[b3] ^ rk[kOff + 3];

        s4 = MUL2[b4] ^ MUL3[b5] ^ b6 ^ b7 ^ rk[kOff + 4];
        s5 = b4 ^ MUL2[b5] ^ MUL3[b6] ^ b7 ^ rk[kOff + 5];
        s6 = b4 ^ b5 ^ MUL2[b6] ^ MUL3[b7] ^ rk[kOff + 6];
        s7 = MUL3[b4] ^ b5 ^ b6 ^ MUL2[b7] ^ rk[kOff + 7];

        s8 = MUL2[b8] ^ MUL3[b9] ^ b10 ^ b11 ^ rk[kOff + 8];
        s9 = b8 ^ MUL2[b9] ^ MUL3[b10] ^ b11 ^ rk[kOff + 9];
        s10 = b8 ^ b9 ^ MUL2[b10] ^ MUL3[b11] ^ rk[kOff + 10];
        s11 = MUL3[b8] ^ b9 ^ b10 ^ MUL2[b11] ^ rk[kOff + 11];

        s12 = MUL2[b12] ^ MUL3[b13] ^ b14 ^ b15 ^ rk[kOff + 12];
        s13 = b12 ^ MUL2[b13] ^ MUL3[b14] ^ b15 ^ rk[kOff + 13];
        s14 = b12 ^ b13 ^ MUL2[b14] ^ MUL3[b15] ^ rk[kOff + 14];
        s15 = MUL3[b12] ^ b13 ^ b14 ^ MUL2[b15] ^ rk[kOff + 15];
        kOff += 16;
      }

      out[0] = SBOX[s0] ^ rk[kOff];
      out[1] = SBOX[s5] ^ rk[kOff + 1];
      out[2] = SBOX[s10] ^ rk[kOff + 2];
      out[3] = SBOX[s15] ^ rk[kOff + 3];
      out[4] = SBOX[s4] ^ rk[kOff + 4];
      out[5] = SBOX[s9] ^ rk[kOff + 5];
      out[6] = SBOX[s14] ^ rk[kOff + 6];
      out[7] = SBOX[s3] ^ rk[kOff + 7];
      out[8] = SBOX[s8] ^ rk[kOff + 8];
      out[9] = SBOX[s13] ^ rk[kOff + 9];
      out[10] = SBOX[s2] ^ rk[kOff + 10];
      out[11] = SBOX[s7] ^ rk[kOff + 11];
      out[12] = SBOX[s12] ^ rk[kOff + 12];
      out[13] = SBOX[s1] ^ rk[kOff + 13];
      out[14] = SBOX[s6] ^ rk[kOff + 14];
      out[15] = SBOX[s11] ^ rk[kOff + 15];
      return out;
    }

    decryptBlock(inp, out) {
      const rk = this.rk;
      const nr = this.nr;
      let kOff = nr * 16;
      let s0 = inp[0] ^ rk[kOff], s1 = inp[1] ^ rk[kOff + 1], s2 = inp[2] ^ rk[kOff + 2], s3 = inp[3] ^ rk[kOff + 3];
      let s4 = inp[4] ^ rk[kOff + 4], s5 = inp[5] ^ rk[kOff + 5], s6 = inp[6] ^ rk[kOff + 6], s7 = inp[7] ^ rk[kOff + 7];
      let s8 = inp[8] ^ rk[kOff + 8], s9 = inp[9] ^ rk[kOff + 9], s10 = inp[10] ^ rk[kOff + 10], s11 = inp[11] ^ rk[kOff + 11];
      let s12 = inp[12] ^ rk[kOff + 12], s13 = inp[13] ^ rk[kOff + 13], s14 = inp[14] ^ rk[kOff + 14], s15 = inp[15] ^ rk[kOff + 15];

      for (let round = nr - 1; round >= 1; round--) {
        kOff -= 16;
        // InvShiftRows + InvSubBytes + AddRoundKey
        const b0 = INV_SBOX[s0] ^ rk[kOff], b1 = INV_SBOX[s13] ^ rk[kOff + 1], b2 = INV_SBOX[s10] ^ rk[kOff + 2], b3 = INV_SBOX[s7] ^ rk[kOff + 3];
        const b4 = INV_SBOX[s4] ^ rk[kOff + 4], b5 = INV_SBOX[s1] ^ rk[kOff + 5], b6 = INV_SBOX[s14] ^ rk[kOff + 6], b7 = INV_SBOX[s11] ^ rk[kOff + 7];
        const b8 = INV_SBOX[s8] ^ rk[kOff + 8], b9 = INV_SBOX[s5] ^ rk[kOff + 9], b10 = INV_SBOX[s2] ^ rk[kOff + 10], b11 = INV_SBOX[s15] ^ rk[kOff + 11];
        const b12 = INV_SBOX[s12] ^ rk[kOff + 12], b13 = INV_SBOX[s9] ^ rk[kOff + 13], b14 = INV_SBOX[s6] ^ rk[kOff + 14], b15 = INV_SBOX[s3] ^ rk[kOff + 15];

        // InvMixColumns
        s0 = MUL14[b0] ^ MUL11[b1] ^ MUL13[b2] ^ MUL9[b3];
        s1 = MUL9[b0] ^ MUL14[b1] ^ MUL11[b2] ^ MUL13[b3];
        s2 = MUL13[b0] ^ MUL9[b1] ^ MUL14[b2] ^ MUL11[b3];
        s3 = MUL11[b0] ^ MUL13[b1] ^ MUL9[b2] ^ MUL14[b3];

        s4 = MUL14[b4] ^ MUL11[b5] ^ MUL13[b6] ^ MUL9[b7];
        s5 = MUL9[b4] ^ MUL14[b5] ^ MUL11[b6] ^ MUL13[b7];
        s6 = MUL13[b4] ^ MUL9[b5] ^ MUL14[b6] ^ MUL11[b7];
        s7 = MUL11[b4] ^ MUL13[b5] ^ MUL9[b6] ^ MUL14[b7];

        s8 = MUL14[b8] ^ MUL11[b9] ^ MUL13[b10] ^ MUL9[b11];
        s9 = MUL9[b8] ^ MUL14[b9] ^ MUL11[b10] ^ MUL13[b11];
        s10 = MUL13[b8] ^ MUL9[b9] ^ MUL14[b10] ^ MUL11[b11];
        s11 = MUL11[b8] ^ MUL13[b9] ^ MUL9[b10] ^ MUL14[b11];

        s12 = MUL14[b12] ^ MUL11[b13] ^ MUL13[b14] ^ MUL9[b15];
        s13 = MUL9[b12] ^ MUL14[b13] ^ MUL11[b14] ^ MUL13[b15];
        s14 = MUL13[b12] ^ MUL9[b13] ^ MUL14[b14] ^ MUL11[b15];
        s15 = MUL11[b12] ^ MUL13[b13] ^ MUL9[b14] ^ MUL14[b15];
      }

      out[0] = INV_SBOX[s0] ^ rk[0];
      out[1] = INV_SBOX[s13] ^ rk[1];
      out[2] = INV_SBOX[s10] ^ rk[2];
      out[3] = INV_SBOX[s7] ^ rk[3];
      out[4] = INV_SBOX[s4] ^ rk[4];
      out[5] = INV_SBOX[s1] ^ rk[5];
      out[6] = INV_SBOX[s14] ^ rk[6];
      out[7] = INV_SBOX[s11] ^ rk[7];
      out[8] = INV_SBOX[s8] ^ rk[8];
      out[9] = INV_SBOX[s5] ^ rk[9];
      out[10] = INV_SBOX[s2] ^ rk[10];
      out[11] = INV_SBOX[s15] ^ rk[11];
      out[12] = INV_SBOX[s12] ^ rk[12];
      out[13] = INV_SBOX[s9] ^ rk[13];
      out[14] = INV_SBOX[s6] ^ rk[14];
      out[15] = INV_SBOX[s3] ^ rk[15];
      return out;
    }
  }

  function inc128BE(ctr16) {
    for (let i = 15; i >= 0; i--) {
      const next = (ctr16[i] + 1) & 0xff;
      ctr16[i] = next;
      if (next !== 0) break;
    }
  }

  function inc32BE(ctr16) {
    const v =
      (((ctr16[12] << 24) | (ctr16[13] << 16) | (ctr16[14] << 8) | ctr16[15]) + 1) >>> 0;
    ctr16[12] = (v >>> 24) & 0xff;
    ctr16[13] = (v >>> 16) & 0xff;
    ctr16[14] = (v >>> 8) & 0xff;
    ctr16[15] = v & 0xff;
  }

  class Ctr128State {
    constructor(bits, keyBytes, ivBytes) {
      const iv = toU8(ivBytes);
      if (iv.byteLength !== 16) {
        throw new Error('Invalid initialization vector');
      }
      this.aes = new AesCipher(bits, keyBytes);
      this.ctr = cloneU8(iv);
      this.ks = new Uint8Array(16);
      this.ksPos = 16;
    }

    apply(dataBytes) {
      const out = cloneU8(dataBytes);
      for (let i = 0; i < out.byteLength; i++) {
        if (this.ksPos === 16) {
          this.aes.encryptBlock(this.ctr, this.ks);
          inc128BE(this.ctr);
          this.ksPos = 0;
        }
        out[i] ^= this.ks[this.ksPos++];
      }
      return out;
    }
  }

  // GF(2^128) multiplication per NIST SP 800-38D §6.3: Z = X * Y mod (1 + alpha^1 + alpha^2 + alpha^7 + alpha^128)
  function gf128Mul(x, y, out) {
    const z = new Uint8Array(16);
    const v = cloneU8(y);
    for (let i = 0; i < 128; i++) {
      if ((x[i >>> 3] >>> (7 - (i & 7))) & 1) {
        for (let j = 0; j < 16; j++) z[j] ^= v[j];
      }
      const lsb = v[15] & 1;
      for (let j = 15; j >= 1; j--) {
        v[j] = (v[j] >>> 1) | ((v[j - 1] & 1) << 7);
      }
      v[0] >>>= 1;
      if (lsb) v[0] ^= 0xe1;
    }
    out.set(z);
    return out;
  }

  function writeU64BitLenBE(buf, offset, byteLen) {
    // byteLen * 8 as 64-bit unsigned integer (safe up to 2^50 bytes)
    const hi = Math.floor(byteLen / 0x20000000) >>> 0;
    const lo = ((byteLen & 0x1fffffff) * 8) >>> 0;
    buf[offset] = (hi >>> 24) & 0xff;
    buf[offset + 1] = (hi >>> 16) & 0xff;
    buf[offset + 2] = (hi >>> 8) & 0xff;
    buf[offset + 3] = hi & 0xff;
    buf[offset + 4] = (lo >>> 24) & 0xff;
    buf[offset + 5] = (lo >>> 16) & 0xff;
    buf[offset + 6] = (lo >>> 8) & 0xff;
    buf[offset + 7] = lo & 0xff;
  }

  function ghashFeedPadded(y, h, bytes) {
    const blk = new Uint8Array(16);
    for (let off = 0; off < bytes.byteLength; off += 16) {
      const end = Math.min(off + 16, bytes.byteLength);
      blk.fill(0);
      blk.set(bytes.subarray(off, end), 0);
      for (let j = 0; j < 16; j++) y[j] ^= blk[j];
      gf128Mul(y, h, y);
    }
  }

  function gcmDeriveJ0(h, iv) {
    const j0 = new Uint8Array(16);
    if (iv.byteLength === 12) {
      j0.set(iv, 0);
      j0[15] = 1;
      return j0;
    }
    ghashFeedPadded(j0, h, iv);
    const lenBlk = new Uint8Array(16);
    writeU64BitLenBE(lenBlk, 8, iv.byteLength);
    for (let j = 0; j < 16; j++) j0[j] ^= lenBlk[j];
    gf128Mul(j0, h, j0);
    return j0;
  }

  function gcmGctr(aes, icb, input) {
    const out = cloneU8(input);
    if (out.byteLength === 0) return out;
    const cb = cloneU8(icb);
    const ks = new Uint8Array(16);
    for (let off = 0; off < out.byteLength; off += 16) {
      aes.encryptBlock(cb, ks);
      const end = Math.min(off + 16, out.byteLength);
      for (let i = off; i < end; i++) {
        out[i] ^= ks[i - off];
      }
      inc32BE(cb);
    }
    return out;
  }

  function gcmComputeTag(aes, h, j0, aad, ciphertext) {
    const s = new Uint8Array(16);
    ghashFeedPadded(s, h, aad);
    ghashFeedPadded(s, h, ciphertext);
    const lenBlk = new Uint8Array(16);
    writeU64BitLenBE(lenBlk, 0, aad.byteLength);
    writeU64BitLenBE(lenBlk, 8, ciphertext.byteLength);
    for (let j = 0; j < 16; j++) s[j] ^= lenBlk[j];
    gf128Mul(s, h, s);
    const mask = new Uint8Array(16);
    aes.encryptBlock(j0, mask);
    for (let j = 0; j < 16; j++) s[j] ^= mask[j];
    return s;
  }

  function gcmEncryptRaw(bits, key, iv, aad, plaintext) {
    const aes = new AesCipher(bits, key);
    const h = aes.encryptBlock(new Uint8Array(16), new Uint8Array(16));
    const j0 = gcmDeriveJ0(h, iv);
    const icb = cloneU8(j0);
    inc32BE(icb);
    const ciphertext = gcmGctr(aes, icb, plaintext);
    const tag = gcmComputeTag(aes, h, j0, aad, ciphertext);
    return { ciphertext, tag };
  }

  function gcmDecryptRaw(bits, key, iv, aad, ciphertext, expectedTag) {
    if (expectedTag.byteLength !== 16) {
      throw new Error('Invalid authentication tag length: ' + expectedTag.byteLength);
    }
    const aes = new AesCipher(bits, key);
    const h = aes.encryptBlock(new Uint8Array(16), new Uint8Array(16));
    const j0 = gcmDeriveJ0(h, iv);
    const computedTag = gcmComputeTag(aes, h, j0, aad, ciphertext);
    if (!ctEq(computedTag, expectedTag)) {
      throw new Error('Unsupported state or unable to authenticate data');
    }
    const icb = cloneU8(j0);
    inc32BE(icb);
    return gcmGctr(aes, icb, ciphertext);
  }

  function parseAesAlgorithm(algorithm) {
    const alg = String(algorithm || '').trim().toLowerCase();
    const parts = alg.split('-');
    if (parts.length !== 3 || parts[0] !== 'aes') {
      throw new Error('Unsupported cipher ' + algorithm);
    }
    const bits = parts[1] === '128' ? 128 : parts[1] === '192' ? 192 : parts[1] === '256' ? 256 : 0;
    if (!bits) throw new Error('Unsupported cipher ' + algorithm);
    return { bits, mode: parts[2] };
  }

  class CipherSession {
    constructor(encrypting, algorithm, keyBytes, ivBytes) {
      const { bits, mode } = parseAesAlgorithm(algorithm);
      const key = toU8(keyBytes);
      const iv = toU8(ivBytes);
      this.encrypting = Boolean(encrypting);
      this.finalized = false;
      this.mode = mode;

      if (mode === 'cbc' || mode === 'ecb') {
        this.aes = new AesCipher(bits, key);
        if (mode === 'cbc') {
          if (iv.byteLength !== 16) throw new Error('Invalid initialization vector');
          this.cbcIv = cloneU8(iv);
        } else {
          this.cbcIv = null;
        }
        this.autoPadding = true;
        this.pendingChunks = [];
        this.pendingLen = 0;
      } else if (mode === 'ctr') {
        this.ctr = new Ctr128State(bits, key, iv);
      } else if (mode === 'gcm') {
        if (key.byteLength !== bits >>> 3) throw new Error('Invalid key length');
        if (iv.byteLength < 1) throw new Error('Invalid initialization vector');
        this.bits = bits;
        this.key = cloneU8(key);
        this.iv = cloneU8(iv);
        this.aad = new Uint8Array(0);
        this.bufferedChunks = [];
        this.authTag = null;
      } else {
        throw new Error('Unsupported cipher ' + algorithm);
      }
    }

    isGcm() {
      return this.mode === 'gcm';
    }

    setAutoPadding(ap) {
      if (this.finalized) throw new Error('cipher released');
      if (this.mode === 'cbc' || this.mode === 'ecb') {
        this.autoPadding = Boolean(ap);
      }
    }

    setAAD(aadBytes) {
      if (this.finalized) throw new Error('cipher released');
      if (this.mode !== 'gcm') {
        throw new Error('Invalid state: setAAD is only supported on AEAD ciphers');
      }
      this.aad = cloneU8(aadBytes);
    }

    setAuthTag(tagBytes) {
      if (this.finalized) throw new Error('cipher released');
      const t = toU8(tagBytes);
      if (this.mode !== 'gcm' || this.encrypting) {
        throw new Error('Invalid state: setAuthTag requires an active GCM decipher');
      }
      if (t.byteLength !== 16) {
        throw new Error('Invalid authentication tag length: ' + t.byteLength);
      }
      this.authTag = cloneU8(t);
    }

    getAuthTag() {
      if (this.mode === 'gcm' && this.encrypting && this.authTag) {
        return cloneU8(this.authTag);
      }
      return null;
    }

    _encryptBlockOne(plain16, out16) {
      if (this.cbcIv) {
        const x = new Uint8Array(16);
        for (let i = 0; i < 16; i++) x[i] = plain16[i] ^ this.cbcIv[i];
        this.aes.encryptBlock(x, out16);
        this.cbcIv.set(out16);
      } else {
        this.aes.encryptBlock(plain16, out16);
      }
    }

    _decryptBlockOne(ct16, out16) {
      if (this.cbcIv) {
        const nextIv = cloneU8(ct16);
        this.aes.decryptBlock(ct16, out16);
        for (let i = 0; i < 16; i++) out16[i] ^= this.cbcIv[i];
        this.cbcIv = nextIv;
      } else {
        this.aes.decryptBlock(ct16, out16);
      }
    }

    update(inputBytes) {
      if (this.finalized) throw new Error('cipher released');
      const input = toU8(inputBytes);
      if (this.mode === 'ctr') {
        return this.ctr.apply(input);
      }
      if (this.mode === 'gcm') {
        if (input.byteLength > 0) this.bufferedChunks.push(cloneU8(input));
        return new Uint8Array(0);
      }

      if (input.byteLength > 0) {
        this.pendingChunks.push(cloneU8(input));
        this.pendingLen += input.byteLength;
      }
      if (this.pendingLen === 0) return new Uint8Array(0);
      const pending = this.pendingChunks.length === 1 ? this.pendingChunks[0] : concatU8(this.pendingChunks);

      if (this.encrypting) {
        const fullLen = (pending.byteLength >>> 4) * 16;
        if (fullLen === 0) {
          this.pendingChunks = [pending];
          return new Uint8Array(0);
        }
        const out = new Uint8Array(fullLen);
        for (let off = 0; off < fullLen; off += 16) {
          this._encryptBlockOne(pending.subarray(off, off + 16), out.subarray(off, off + 16));
        }
        const rem = pending.slice(fullLen);
        this.pendingChunks = rem.byteLength ? [rem] : [];
        this.pendingLen = rem.byteLength;
        return out;
      }

      if (this.autoPadding) {
        if (pending.byteLength <= 16) {
          this.pendingChunks = [pending];
          return new Uint8Array(0);
        }
        const emitBlocks = Math.floor((pending.byteLength - 1) / 16);
        const emitLen = emitBlocks * 16;
        const out = new Uint8Array(emitLen);
        for (let off = 0; off < emitLen; off += 16) {
          this._decryptBlockOne(pending.subarray(off, off + 16), out.subarray(off, off + 16));
        }
        const rem = pending.slice(emitLen);
        this.pendingChunks = [rem];
        this.pendingLen = rem.byteLength;
        return out;
      }

      const fullLen = (pending.byteLength >>> 4) * 16;
      if (fullLen === 0) {
        this.pendingChunks = [pending];
        return new Uint8Array(0);
      }
      const out = new Uint8Array(fullLen);
      for (let off = 0; off < fullLen; off += 16) {
        this._decryptBlockOne(pending.subarray(off, off + 16), out.subarray(off, off + 16));
      }
      const rem = pending.slice(fullLen);
      this.pendingChunks = rem.byteLength ? [rem] : [];
      this.pendingLen = rem.byteLength;
      return out;
    }

    finish() {
      if (this.finalized) throw new Error('cipher released');
      this.finalized = true;

      if (this.mode === 'ctr') {
        return new Uint8Array(0);
      }
      if (this.mode === 'gcm') {
        const buf = concatU8(this.bufferedChunks);
        this.bufferedChunks = [];
        if (this.encrypting) {
          const { ciphertext, tag } = gcmEncryptRaw(this.bits, this.key, this.iv, this.aad, buf);
          this.authTag = tag;
          return ciphertext;
        }
        if (!this.authTag) {
          throw new Error('Unsupported state or unable to authenticate data');
        }
        return gcmDecryptRaw(this.bits, this.key, this.iv, this.aad, buf, this.authTag);
      }

      const rem = concatU8(this.pendingChunks);
      this.pendingChunks = [];
      this.pendingLen = 0;

      if (this.encrypting) {
        if (this.autoPadding) {
          const pad = 16 - rem.byteLength;
          const finalBlk = new Uint8Array(16).fill(pad);
          finalBlk.set(rem, 0);
          const out = new Uint8Array(16);
          this._encryptBlockOne(finalBlk, out);
          return out;
        }
        if (rem.byteLength === 0) return new Uint8Array(0);
        throw new Error('wrong final block length');
      }

      if (this.autoPadding) {
        if (rem.byteLength !== 16) throw new Error('bad decrypt');
        const blk = new Uint8Array(16);
        this._decryptBlockOne(rem, blk);
        const pad = blk[15];
        if (pad === 0 || pad > 16) throw new Error('bad decrypt');
        for (let i = 16 - pad; i < 16; i++) {
          if (blk[i] !== pad) throw new Error('bad decrypt');
        }
        return blk.slice(0, 16 - pad);
      }
      if (rem.byteLength === 0) return new Uint8Array(0);
      if (rem.byteLength === 16) {
        const blk = new Uint8Array(16);
        this._decryptBlockOne(rem, blk);
        return blk;
      }
      throw new Error('bad decrypt');
    }
  }

  function aes256CbcPkcs7(input, key32, iv16, encrypt) {
    const sess = new CipherSession(encrypt, 'aes-256-cbc', key32, iv16);
    const a = sess.update(input);
    const b = sess.finish();
    return concatU8([a, b]);
  }

  // ==========================================================================
  // 3. Pure TypedArray MD5, SHA-1, SHA-256, SHA-384, SHA-512, HMAC, HKDF
  // ==========================================================================

  const MD5_S = Uint8Array.of(
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
  );
  const MD5_K = (() => {
    const k = new Uint32Array(64);
    for (let i = 0; i < 64; i++) {
      k[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;
    }
    return k;
  })();

  class Md5State {
    constructor() {
      this.h = Uint32Array.of(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
      this.buf = new Uint8Array(64);
      this.bufLen = 0;
      this.totalBytes = 0;
    }
    _compress(block, off) {
      const m = new Uint32Array(16);
      for (let i = 0; i < 16; i++) {
        const p = off + i * 4;
        m[i] =
          (block[p] | (block[p + 1] << 8) | (block[p + 2] << 16) | (block[p + 3] << 24)) >>> 0;
      }
      let a = this.h[0], b = this.h[1], c = this.h[2], d = this.h[3];
      for (let i = 0; i < 64; i++) {
        let f, g;
        if (i < 16) {
          f = (b & c) | (~b & d);
          g = i;
        } else if (i < 32) {
          f = (d & b) | (~d & c);
          g = (5 * i + 1) & 15;
        } else if (i < 48) {
          f = b ^ c ^ d;
          g = (3 * i + 5) & 15;
        } else {
          f = c ^ (b | ~d);
          g = (7 * i) & 15;
        }
        const tmp = d;
        d = c;
        c = b;
        const sum = (a + f + MD5_K[i] + m[g]) >>> 0;
        const s = MD5_S[i];
        b = (b + ((sum << s) | (sum >>> (32 - s)))) >>> 0;
        a = tmp;
      }
      this.h[0] = (this.h[0] + a) >>> 0;
      this.h[1] = (this.h[1] + b) >>> 0;
      this.h[2] = (this.h[2] + c) >>> 0;
      this.h[3] = (this.h[3] + d) >>> 0;
    }
    update(data) {
      const u8 = toU8(data);
      let off = 0;
      this.totalBytes += u8.byteLength;
      if (this.bufLen > 0) {
        const take = Math.min(64 - this.bufLen, u8.byteLength);
        this.buf.set(u8.subarray(0, take), this.bufLen);
        this.bufLen += take;
        off += take;
        if (this.bufLen === 64) {
          this._compress(this.buf, 0);
          this.bufLen = 0;
        }
      }
      for (; off + 64 <= u8.byteLength; off += 64) {
        this._compress(u8, off);
      }
      if (off < u8.byteLength) {
        this.buf.set(u8.subarray(off), 0);
        this.bufLen = u8.byteLength - off;
      }
    }
    finalize() {
      const pad = new Uint8Array(this.bufLen < 56 ? 64 : 128);
      pad.set(this.buf.subarray(0, this.bufLen), 0);
      pad[this.bufLen] = 0x80;
      const bitLo = ((this.totalBytes & 0x1fffffff) * 8) >>> 0;
      const bitHi = Math.floor(this.totalBytes / 0x20000000) >>> 0;
      const lenOff = pad.byteLength - 8;
      pad[lenOff] = bitLo & 0xff;
      pad[lenOff + 1] = (bitLo >>> 8) & 0xff;
      pad[lenOff + 2] = (bitLo >>> 16) & 0xff;
      pad[lenOff + 3] = (bitLo >>> 24) & 0xff;
      pad[lenOff + 4] = bitHi & 0xff;
      pad[lenOff + 5] = (bitHi >>> 8) & 0xff;
      pad[lenOff + 6] = (bitHi >>> 16) & 0xff;
      pad[lenOff + 7] = (bitHi >>> 24) & 0xff;
      for (let off = 0; off < pad.byteLength; off += 64) {
        this._compress(pad, off);
      }
      const out = new Uint8Array(16);
      for (let i = 0; i < 4; i++) {
        const w = this.h[i];
        out[i * 4] = w & 0xff;
        out[i * 4 + 1] = (w >>> 8) & 0xff;
        out[i * 4 + 2] = (w >>> 16) & 0xff;
        out[i * 4 + 3] = (w >>> 24) & 0xff;
      }
      return out;
    }
  }

  class Sha1State {
    constructor() {
      this.h = Uint32Array.of(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0);
      this.buf = new Uint8Array(64);
      this.bufLen = 0;
      this.totalBytes = 0;
      this.w = new Uint32Array(80);
    }
    _compress(block, off) {
      const w = this.w;
      for (let i = 0; i < 16; i++) {
        const p = off + i * 4;
        w[i] =
          ((block[p] << 24) | (block[p + 1] << 16) | (block[p + 2] << 8) | block[p + 3]) >>> 0;
      }
      for (let i = 16; i < 80; i++) {
        const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        w[i] = ((x << 1) | (x >>> 31)) >>> 0;
      }
      let a = this.h[0], b = this.h[1], c = this.h[2], d = this.h[3], e = this.h[4];
      for (let i = 0; i < 80; i++) {
        let f, k;
        if (i < 20) {
          f = (b & c) | (~b & d);
          k = 0x5a827999;
        } else if (i < 40) {
          f = b ^ c ^ d;
          k = 0x6ed9eba1;
        } else if (i < 60) {
          f = (b & c) | (b & d) | (c & d);
          k = 0x8f1bbcdc;
        } else {
          f = b ^ c ^ d;
          k = 0xca62c1d6;
        }
        const temp = ((((a << 5) | (a >>> 27)) >>> 0) + f + e + k + w[i]) >>> 0;
        e = d;
        d = c;
        c = ((b << 30) | (b >>> 2)) >>> 0;
        b = a;
        a = temp;
      }
      this.h[0] = (this.h[0] + a) >>> 0;
      this.h[1] = (this.h[1] + b) >>> 0;
      this.h[2] = (this.h[2] + c) >>> 0;
      this.h[3] = (this.h[3] + d) >>> 0;
      this.h[4] = (this.h[4] + e) >>> 0;
    }
    update(data) {
      const u8 = toU8(data);
      let off = 0;
      this.totalBytes += u8.byteLength;
      if (this.bufLen > 0) {
        const take = Math.min(64 - this.bufLen, u8.byteLength);
        this.buf.set(u8.subarray(0, take), this.bufLen);
        this.bufLen += take;
        off += take;
        if (this.bufLen === 64) {
          this._compress(this.buf, 0);
          this.bufLen = 0;
        }
      }
      for (; off + 64 <= u8.byteLength; off += 64) {
        this._compress(u8, off);
      }
      if (off < u8.byteLength) {
        this.buf.set(u8.subarray(off), 0);
        this.bufLen = u8.byteLength - off;
      }
    }
    finalize() {
      const pad = new Uint8Array(this.bufLen < 56 ? 64 : 128);
      pad.set(this.buf.subarray(0, this.bufLen), 0);
      pad[this.bufLen] = 0x80;
      writeU64BitLenBE(pad, pad.byteLength - 8, this.totalBytes);
      for (let off = 0; off < pad.byteLength; off += 64) {
        this._compress(pad, off);
      }
      const out = new Uint8Array(20);
      for (let i = 0; i < 5; i++) {
        const w = this.h[i];
        out[i * 4] = (w >>> 24) & 0xff;
        out[i * 4 + 1] = (w >>> 16) & 0xff;
        out[i * 4 + 2] = (w >>> 8) & 0xff;
        out[i * 4 + 3] = w & 0xff;
      }
      return out;
    }
  }

  const SHA256_K = Uint32Array.of(
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  );

  function rotr32(x, n) {
    return ((x >>> n) | (x << (32 - n))) >>> 0;
  }

  class Sha256State {
    constructor() {
      this.h = Uint32Array.of(
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
      );
      this.buf = new Uint8Array(64);
      this.bufLen = 0;
      this.totalBytes = 0;
      this.w = new Uint32Array(64);
    }
    _compress(block, off) {
      const w = this.w;
      for (let i = 0; i < 16; i++) {
        const p = off + i * 4;
        w[i] =
          ((block[p] << 24) | (block[p + 1] << 16) | (block[p + 2] << 8) | block[p + 3]) >>> 0;
      }
      for (let i = 16; i < 64; i++) {
        const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = this.h[0], b = this.h[1], c = this.h[2], d = this.h[3];
      let e = this.h[4], f = this.h[5], g = this.h[6], h = this.h[7];
      for (let i = 0; i < 64; i++) {
        const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;
        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }
      this.h[0] = (this.h[0] + a) >>> 0;
      this.h[1] = (this.h[1] + b) >>> 0;
      this.h[2] = (this.h[2] + c) >>> 0;
      this.h[3] = (this.h[3] + d) >>> 0;
      this.h[4] = (this.h[4] + e) >>> 0;
      this.h[5] = (this.h[5] + f) >>> 0;
      this.h[6] = (this.h[6] + g) >>> 0;
      this.h[7] = (this.h[7] + h) >>> 0;
    }
    update(data) {
      const u8 = toU8(data);
      let off = 0;
      this.totalBytes += u8.byteLength;
      if (this.bufLen > 0) {
        const take = Math.min(64 - this.bufLen, u8.byteLength);
        this.buf.set(u8.subarray(0, take), this.bufLen);
        this.bufLen += take;
        off += take;
        if (this.bufLen === 64) {
          this._compress(this.buf, 0);
          this.bufLen = 0;
        }
      }
      for (; off + 64 <= u8.byteLength; off += 64) {
        this._compress(u8, off);
      }
      if (off < u8.byteLength) {
        this.buf.set(u8.subarray(off), 0);
        this.bufLen = u8.byteLength - off;
      }
    }
    finalize() {
      const pad = new Uint8Array(this.bufLen < 56 ? 64 : 128);
      pad.set(this.buf.subarray(0, this.bufLen), 0);
      pad[this.bufLen] = 0x80;
      writeU64BitLenBE(pad, pad.byteLength - 8, this.totalBytes);
      for (let off = 0; off < pad.byteLength; off += 64) {
        this._compress(pad, off);
      }
      const out = new Uint8Array(32);
      for (let i = 0; i < 8; i++) {
        const w = this.h[i];
        out[i * 4] = (w >>> 24) & 0xff;
        out[i * 4 + 1] = (w >>> 16) & 0xff;
        out[i * 4 + 2] = (w >>> 8) & 0xff;
        out[i * 4 + 3] = w & 0xff;
      }
      return out;
    }
  }

  const MASK64 = 0xffffffffffffffffn;
  const SHA512_K = new BigUint64Array([
    0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
    0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
    0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
    0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
    0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
    0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
    0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
    0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
    0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
    0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
    0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
    0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
    0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
    0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
    0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
    0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
    0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
    0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
    0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
    0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
  ]);
  const SHA512_IV = new BigUint64Array([
    0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
    0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
  ]);
  const SHA384_IV = new BigUint64Array([
    0xcbbb9d5dc1059ed8n, 0x629a292a367cd507n, 0x9159015a3070dd17n, 0x152fecd8f70e5939n,
    0x67332667ffc00b31n, 0x8eb44a8768581511n, 0xdb0c2e0d64f98fa7n, 0x47b5481dbefa4fa4n,
  ]);

  function rotr64(x, n) {
    return ((x >> n) | ((x << (64n - n)) & MASK64)) & MASK64;
  }

  class Sha512FamilyState {
    constructor(is384) {
      this.is384 = Boolean(is384);
      this.h = new BigUint64Array(is384 ? SHA384_IV : SHA512_IV);
      this.buf = new Uint8Array(128);
      this.bufLen = 0;
      this.totalBytes = 0n;
      this.w = new BigUint64Array(80);
    }
    _compress(block, off) {
      const w = this.w;
      const dv = new DataView(block.buffer, block.byteOffset + off, 128);
      for (let i = 0; i < 16; i++) {
        w[i] = dv.getBigUint64(i * 8, false);
      }
      for (let i = 16; i < 80; i++) {
        const w15 = w[i - 15];
        const w2 = w[i - 2];
        const s0 = rotr64(w15, 1n) ^ rotr64(w15, 8n) ^ (w15 >> 7n);
        const s1 = rotr64(w2, 19n) ^ rotr64(w2, 61n) ^ (w2 >> 6n);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
      }
      let a = this.h[0], b = this.h[1], c = this.h[2], d = this.h[3];
      let e = this.h[4], f = this.h[5], g = this.h[6], h = this.h[7];
      for (let i = 0; i < 80; i++) {
        const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
        const ch = (e & f) ^ ((~e & MASK64) & g);
        const temp1 = (h + S1 + ch + SHA512_K[i] + w[i]) & MASK64;
        const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) & MASK64;
        h = g;
        g = f;
        f = e;
        e = (d + temp1) & MASK64;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) & MASK64;
      }
      this.h[0] = (this.h[0] + a) & MASK64;
      this.h[1] = (this.h[1] + b) & MASK64;
      this.h[2] = (this.h[2] + c) & MASK64;
      this.h[3] = (this.h[3] + d) & MASK64;
      this.h[4] = (this.h[4] + e) & MASK64;
      this.h[5] = (this.h[5] + f) & MASK64;
      this.h[6] = (this.h[6] + g) & MASK64;
      this.h[7] = (this.h[7] + h) & MASK64;
    }
    update(data) {
      const u8 = toU8(data);
      let off = 0;
      this.totalBytes += BigInt(u8.byteLength);
      if (this.bufLen > 0) {
        const take = Math.min(128 - this.bufLen, u8.byteLength);
        this.buf.set(u8.subarray(0, take), this.bufLen);
        this.bufLen += take;
        off += take;
        if (this.bufLen === 128) {
          this._compress(this.buf, 0);
          this.bufLen = 0;
        }
      }
      for (; off + 128 <= u8.byteLength; off += 128) {
        this._compress(u8, off);
      }
      if (off < u8.byteLength) {
        this.buf.set(u8.subarray(off), 0);
        this.bufLen = u8.byteLength - off;
      }
    }
    finalize() {
      const pad = new Uint8Array(this.bufLen < 112 ? 128 : 256);
      pad.set(this.buf.subarray(0, this.bufLen), 0);
      pad[this.bufLen] = 0x80;
      const bitLen = this.totalBytes * 8n;
      const hi = (bitLen >> 64n) & MASK64;
      const lo = bitLen & MASK64;
      const dvPad = new DataView(pad.buffer);
      dvPad.setBigUint64(pad.byteLength - 16, hi, false);
      dvPad.setBigUint64(pad.byteLength - 8, lo, false);
      for (let off = 0; off < pad.byteLength; off += 128) {
        this._compress(pad, off);
      }
      const words = this.is384 ? 6 : 8;
      const out = new Uint8Array(words * 8);
      const dvOut = new DataView(out.buffer);
      for (let i = 0; i < words; i++) {
        dvOut.setBigUint64(i * 8, this.h[i], false);
      }
      return out;
    }
  }

  function createHasher(algorithm) {
    const norm = String(algorithm || '').trim().toLowerCase().replace(/-/g, '');
    switch (norm) {
      case 'md5':
        return new Md5State();
      case 'sha1':
        return new Sha1State();
      case 'sha256':
        return new Sha256State();
      case 'sha384':
        return new Sha512FamilyState(true);
      case 'sha512':
        return new Sha512FamilyState(false);
      default:
        throw new Error('Digest method not supported: ' + algorithm);
    }
  }

  function hashBytes(algorithm, dataBytes) {
    const h = createHasher(algorithm);
    h.update(dataBytes);
    return h.finalize();
  }

  function hmacBytes(algorithm, keyBytes, dataBytes) {
    const norm = String(algorithm || '').trim().toLowerCase().replace(/-/g, '');
    const blockLen = norm === 'sha384' || norm === 'sha512' ? 128 : 64;
    let key = toU8(keyBytes);
    if (key.byteLength > blockLen) {
      key = hashBytes(norm, key);
    }
    const ipad = new Uint8Array(blockLen).fill(0x36);
    const opad = new Uint8Array(blockLen).fill(0x5c);
    for (let i = 0; i < key.byteLength; i++) {
      ipad[i] ^= key[i];
      opad[i] ^= key[i];
    }
    const inner = createHasher(norm);
    inner.update(ipad);
    inner.update(toU8(dataBytes));
    const innerDigest = inner.finalize();

    const outer = createHasher(norm);
    outer.update(opad);
    outer.update(innerDigest);
    return outer.finalize();
  }

  // RFC 5869 HKDF-SHA256
  function hkdfSha256(ikmBytes, saltBytes, infoBytes, okmLen) {
    const salt =
      saltBytes && toU8(saltBytes).byteLength > 0 ? toU8(saltBytes) : new Uint8Array(32);
    const prk = hmacBytes('sha256', salt, toU8(ikmBytes));
    const info = infoBytes ? toU8(infoBytes) : new Uint8Array(0);
    const n = Math.ceil(okmLen / 32);
    if (n > 255) throw new Error('HKDF output length too large');
    const out = new Uint8Array(okmLen);
    let t = new Uint8Array(0);
    let written = 0;
    for (let i = 1; i <= n; i++) {
      const msg = new Uint8Array(t.byteLength + info.byteLength + 1);
      msg.set(t, 0);
      msg.set(info, t.byteLength);
      msg[t.byteLength + info.byteLength] = i;
      t = hmacBytes('sha256', prk, msg);
      const take = Math.min(32, okmLen - written);
      out.set(t.subarray(0, take), written);
      written += take;
    }
    return out;
  }

  // ==========================================================================
  // 4. CryptoBridge (`crates/olaz-core/src/crypto.rs:599-988`)
  // ==========================================================================

  class CryptoBridge {
    constructor() {
      this.nextHandle = 1;
      this.ciphers = new Map();
      this.hashes = new Map();
    }

    _allocHandle() {
      return this.nextHandle++;
    }

    encrypt(args = []) {
      return this._cryptOneShot(true, args);
    }

    decrypt(args = []) {
      return this._cryptOneShot(false, args);
    }

    _cryptOneShot(encrypting, args) {
      const encMap = args[4] && typeof args[4] === 'object' ? args[4] : null;
      const optMap = args[5] && typeof args[5] === 'object' ? args[5] : null;

      const alg = typeof args[1] === 'string' ? args[1] : 'aes-256-cbc';
      const keyEnc = encMap && typeof encMap.key === 'string' ? encMap.key : undefined;
      const ivEnc =
        encMap && typeof encMap.iv === 'string' ? encMap.iv : keyEnc;
      const inputEnc = encMap && typeof encMap.input === 'string' ? encMap.input : undefined;
      const outputEnc = encMap && typeof encMap.output === 'string' ? encMap.output : undefined;

      const data = decodeInput(args[0], inputEnc);
      const key = decodeInput(args[2], keyEnc !== undefined ? keyEnc : 'utf8');
      const iv = isNullOrUndefinedWire(args[3])
        ? new Uint8Array(16)
        : decodeInput(args[3], ivEnc !== undefined ? ivEnc : 'utf8');

      if (alg.trim().toLowerCase().endsWith('-gcm') && iv.byteLength !== 12 && iv.byteLength !== 16) {
        throw new Error('Invalid initialization vector');
      }

      const session = new CipherSession(encrypting, alg, key, iv);
      if (optMap) {
        if (typeof optMap.autoPadding === 'boolean') {
          session.setAutoPadding(optMap.autoPadding);
        }
        if (optMap.aad !== undefined && !isNullOrUndefinedWire(optMap.aad)) {
          session.setAAD(decodeInput(optMap.aad, undefined));
        }
        if (!encrypting && optMap.authTag !== undefined && !isNullOrUndefinedWire(optMap.authTag)) {
          session.setAuthTag(decodeInput(optMap.authTag, undefined));
        }
      }

      const a = session.update(data);
      const b = session.finish();
      return encodeOutput(concatU8([a, b]), outputEnc);
    }

    hash(args = []) {
      const alg = typeof args[1] === 'string' ? args[1] : 'sha256';
      const inEnc = typeof args[2] === 'string' ? args[2] : undefined;
      const outEnc = typeof args[3] === 'string' ? args[3] : undefined;
      const data = decodeInput(args[0], inEnc);
      const digest = hashBytes(alg, data);
      return encodeOutput(digest, outEnc);
    }

    randomBytes(args = []) {
      const n =
        typeof args[0] === 'number' && Number.isFinite(args[0]) && args[0] >= 0
          ? Math.floor(args[0])
          : null;
      if (n === null) throw new Error('size must be a non-negative integer');
      return encodeWireArrayBuffer(csprngBytes(n));
    }

    cipherCreate(args = []) {
      const encrypting = args[0] === 'cipher' || args[0] === true;
      const alg = typeof args[1] === 'string' ? args[1] : null;
      if (!alg) throw new Error('missing cipher algorithm');
      const key = decodeInput(args[2], 'utf8');
      const iv = decodeInput(args[3], 'utf8');
      if (alg.trim().toLowerCase().endsWith('-gcm') && iv.byteLength !== 12 && iv.byteLength !== 16) {
        throw new Error('Invalid initialization vector');
      }
      const session = new CipherSession(encrypting, alg, key, iv);
      const h = this._allocHandle();
      this.ciphers.set(h, session);
      return h;
    }

    cipherUpdate(args = []) {
      const h = this._parseHandle(args[0]);
      const data = decodeInput(args[1], typeof args[2] === 'string' ? args[2] : undefined);
      const outEnc = typeof args[3] === 'string' ? args[3] : undefined;
      const sess = this.ciphers.get(h);
      if (!sess) throw new Error('cipher released');
      return encodeOutput(sess.update(data), outEnc);
    }

    cipherFinal(args = []) {
      const h = this._parseHandle(args[0]);
      const outEnc = typeof args[1] === 'string' ? args[1] : undefined;
      const sess = this.ciphers.get(h);
      if (!sess) throw new Error('cipher released');
      const keepForAuthTag = sess.isGcm() && sess.encrypting;
      let out;
      try {
        out = sess.finish();
      } catch (err) {
        this.ciphers.delete(h);
        throw err;
      }
      if (!keepForAuthTag) {
        this.ciphers.delete(h);
      }
      return encodeOutput(out, outEnc);
    }

    cipherOption(args = []) {
      const h = this._parseHandle(args[0]);
      const opt = typeof args[1] === 'string' ? args[1] : '';
      switch (opt) {
        case 'autoPadding': {
          const ap = args[2] === undefined ? true : Boolean(args[2]);
          const sess = this.ciphers.get(h);
          if (!sess) throw new Error('cipher released');
          sess.setAutoPadding(ap);
          return wireUndefined();
        }
        case 'authTag': {
          const tag = decodeInput(args[2], undefined);
          const sess = this.ciphers.get(h);
          if (!sess) throw new Error('cipher released');
          sess.setAuthTag(tag);
          return wireUndefined();
        }
        case 'aad': {
          const aad = decodeInput(args[2], undefined);
          const sess = this.ciphers.get(h);
          if (!sess) throw new Error('cipher released');
          sess.setAAD(aad);
          return wireUndefined();
        }
        case 'getAuthTag': {
          const sess = this.ciphers.get(h);
          if (!sess) return null;
          const tag = sess.getAuthTag();
          if (sess.finalized) {
            this.ciphers.delete(h);
          }
          return tag ? encodeWireArrayBuffer(tag) : null;
        }
        default:
          throw new Error('Unknown cipher option: ' + opt);
      }
    }

    cipherSetAAD(args = []) {
      return this.cipherOption([args[0], 'aad', args[1]]);
    }

    cipherSetAuthTag(args = []) {
      return this.cipherOption([args[0], 'authTag', args[1]]);
    }

    cipherGetAuthTag(args = []) {
      return this.cipherOption([args[0], 'getAuthTag']);
    }

    hashCreate(args = []) {
      const alg = typeof args[0] === 'string' ? args[0] : 'sha256';
      const state = createHasher(alg);
      const h = this._allocHandle();
      this.hashes.set(h, state);
      return h;
    }

    hashUpdate(args = []) {
      const h = this._parseHandle(args[0]);
      const data = decodeInput(args[1], typeof args[2] === 'string' ? args[2] : undefined);
      const state = this.hashes.get(h);
      if (!state) throw new Error('hash released');
      state.update(data);
      return wireUndefined();
    }

    hashDigest(args = []) {
      const h = this._parseHandle(args[0]);
      const outEnc = typeof args[1] === 'string' ? args[1] : undefined;
      const state = this.hashes.get(h);
      if (!state) throw new Error('hash released');
      this.hashes.delete(h);
      return encodeOutput(state.finalize(), outEnc);
    }

    _parseHandle(val) {
      if (typeof val === 'number' && Number.isInteger(val) && val >= 0) return val;
      throw new Error('invalid handle');
    }

    dispatchSync(path, args = []) {
      const raw = String(path || '');
      const method = raw.startsWith('$znode.crypto.') ? raw.slice('$znode.crypto.'.length) : raw;
      switch (method) {
        case 'encrypt':
          return this.encrypt(args);
        case 'decrypt':
          return this.decrypt(args);
        case 'hash':
          return this.hash(args);
        case 'randomBytes':
          return this.randomBytes(args);
        case '__cipherCreate':
        case 'cipherCreate':
          return this.cipherCreate(args);
        case '__cipherUpdate':
        case 'cipherUpdate':
          return this.cipherUpdate(args);
        case '__cipherFinal':
        case 'cipherFinal':
          return this.cipherFinal(args);
        case '__cipherOption':
        case 'cipherOption':
          return this.cipherOption(args);
        case '__cipherSetAutoPadding':
        case 'cipherSetAutoPadding':
          return this.cipherOption([args[0], 'autoPadding', args[1] === undefined ? true : args[1]]);
        case '__cipherSetAAD':
        case 'cipherSetAAD':
          return this.cipherSetAAD(args);
        case '__cipherSetAuthTag':
        case 'cipherSetAuthTag':
          return this.cipherSetAuthTag(args);
        case '__cipherGetAuthTag':
        case 'cipherGetAuthTag':
          return this.cipherGetAuthTag(args);
        case '__hashCreate':
        case 'hashCreate':
          return this.hashCreate(args);
        case '__hashUpdate':
        case 'hashUpdate':
          return this.hashUpdate(args);
        case '__hashDigest':
        case 'hashDigest':
          return this.hashDigest(args);
        default:
          throw new Error('Unknown crypto method: ' + path);
      }
    }
  }

  // ==========================================================================
  // 5. SafeStorage (`crates/olaz-core/src/vault.rs:22-155`)
  // ==========================================================================

  const SAFE_STORAGE_KEY_STR = 'd9c07b9de9915af401607d3f360211ac';
  const SAFE_STORAGE_KEY = UTF8_ENC.encode(SAFE_STORAGE_KEY_STR);
  const SAFE_STORAGE_IV = Uint8Array.of(
    155, 72, 37, 195, 9, 217, 80, 42, 145, 102, 171, 75, 214, 176, 134, 18
  );

  class SafeStorage {
    constructor(backingHooks) {
      this._localStore = { zsskv: '2', zsskd: {} };
      this._hooks = backingHooks || null;
    }

    static encryptString(plaintext) {
      const ct = aes256CbcPkcs7(
        UTF8_ENC.encode(String(plaintext)),
        SAFE_STORAGE_KEY,
        SAFE_STORAGE_IV,
        true
      );
      return bytesToBase64(ct, false);
    }

    static decryptString(sealedBase64) {
      const ct = decodeBase64Forgiving(String(sealedBase64));
      const pt = aes256CbcPkcs7(ct, SAFE_STORAGE_KEY, SAFE_STORAGE_IV, false);
      return UTF8_DEC.decode(pt);
    }

    encryptString(plaintext) {
      return SafeStorage.encryptString(plaintext);
    }

    decryptString(sealedBase64) {
      return SafeStorage.decryptString(sealedBase64);
    }

    _readStore() {
      if (this._hooks && typeof this._hooks.readStore === 'function') {
        const s = this._hooks.readStore('zsafe-storage');
        if (s && typeof s === 'object') return s;
      }
      return this._localStore;
    }

    _writeStore(storeObj) {
      this._localStore = storeObj;
      if (this._hooks && typeof this._hooks.writeStore === 'function') {
        this._hooks.writeStore('zsafe-storage', storeObj);
      }
    }

    getEntry(key) {
      const k = String(key || '');
      if (k.includes('.')) return null;
      const store = this._readStore();
      const kd = store && typeof store.zsskd === 'object' && store.zsskd ? store.zsskd : null;
      if (!kd || typeof kd[k] !== 'string') return null;
      try {
        return SafeStorage.decryptString(kd[k]);
      } catch {
        return null;
      }
    }

    setEntry(key, value) {
      const k = String(key || '');
      if (k.includes('.')) return;
      const sealed = SafeStorage.encryptString(String(value));
      const prev = this._readStore();
      const kd = Object.assign({}, prev && typeof prev.zsskd === 'object' && prev.zsskd ? prev.zsskd : {});
      kd[k] = sealed;
      const next = Object.assign({}, prev || {}, { zsskv: '2', zsskd: kd });
      this._writeStore(next);
    }

    execute(method, args = []) {
      switch (String(method || '')) {
        case 'encryptString':
          if (typeof args[0] !== 'string') throw new Error('zsafestorage.encryptString requires string');
          return SafeStorage.encryptString(args[0]);
        case 'decryptString':
          if (typeof args[0] !== 'string') throw new Error('zsafestorage.decryptString requires string');
          return SafeStorage.decryptString(args[0]);
        case 'get':
          if (typeof args[0] !== 'string') return null;
          return this.getEntry(args[0]);
        case 'set':
          if (typeof args[0] === 'string' && typeof args[1] === 'string') {
            this.setEntry(args[0], args[1]);
          }
          return wireUndefined();
        default:
          return wireUndefined();
      }
    }
  }

  // ==========================================================================
  // 6. KeychainCipher (`crates/olaz-core/src/vault.rs:498-660`)
  // ==========================================================================

  const KEYCHAIN_VERSION = 0x49;
  const KEYCHAIN_MIN_LEN = 65; // 1 + 16 + 16 + 0 + 32
  const KEYCHAIN_KDF_INFO = UTF8_ENC.encode('ZprotocolSecureKDF');

  class KeychainCipher {
    constructor(backing) {
      this._keys = new Map();
      this._backing = backing || null;
    }

    static accountKeyName(identifier) {
      return 'zprotocol.' + String(identifier || '').toLowerCase();
    }

    static encryptWithRootKey(rootKeyBytes, plaintextBytes, customIv16, customSalt16) {
      const rootKey = toU8(rootKeyBytes);
      if (rootKey.byteLength !== 32) {
        throw new Error('corrupt 32-byte root key (got ' + rootKey.byteLength + ' bytes)');
      }
      const iv = customIv16 ? toU8(customIv16) : csprngBytes(16);
      const salt = customSalt16 ? toU8(customSalt16) : csprngBytes(16);
      if (iv.byteLength !== 16 || salt.byteLength !== 16) {
        throw new Error('KeychainCipher IV and salt must be 16 bytes');
      }
      const okm = hkdfSha256(rootKey, salt, KEYCHAIN_KDF_INFO, 64);
      const encKey = okm.subarray(0, 32);
      const macKey = okm.subarray(32, 64);
      const ct = aes256CbcPkcs7(toU8(plaintextBytes), encKey, iv, true);
      const macInput = concatU8([ct, iv, salt]);
      const tag = hmacBytes('sha256', macKey, macInput);

      const envelope = new Uint8Array(1 + 16 + 16 + ct.byteLength + 32);
      envelope[0] = KEYCHAIN_VERSION;
      envelope.set(iv, 1);
      envelope.set(salt, 17);
      envelope.set(ct, 33);
      envelope.set(tag, 33 + ct.byteLength);
      return envelope;
    }

    static decryptWithRootKey(rootKeyBytes, envelopeBytes) {
      const rootKey = toU8(rootKeyBytes);
      if (rootKey.byteLength !== 32) {
        throw new Error('corrupt 32-byte root key (got ' + rootKey.byteLength + ' bytes)');
      }
      const env = toU8(envelopeBytes);
      if (env.byteLength < KEYCHAIN_MIN_LEN || env[0] !== KEYCHAIN_VERSION) {
        throw new Error('invalid keychain envelope');
      }
      const iv = env.subarray(1, 17);
      const salt = env.subarray(17, 33);
      const ct = env.subarray(33, env.byteLength - 32);
      const tag = env.subarray(env.byteLength - 32);

      const okm = hkdfSha256(rootKey, salt, KEYCHAIN_KDF_INFO, 64);
      const encKey = okm.subarray(0, 32);
      const macKey = okm.subarray(32, 64);
      const macInput = concatU8([ct, iv, salt]);
      const expectedTag = hmacBytes('sha256', macKey, macInput);
      if (!ctEq(tag, expectedTag)) {
        throw new Error('keychain envelope HMAC verification failed');
      }
      return aes256CbcPkcs7(ct, encKey, iv, false);
    }

    getRootKey(identifier, createIfMissing) {
      const name = KeychainCipher.accountKeyName(identifier);
      if (this._backing && typeof this._backing.getKey === 'function') {
        const existing = this._backing.getKey(name);
        if (existing) return toU8(existing);
        if (!createIfMissing) return null;
        const fresh = csprngBytes(32);
        if (typeof this._backing.setKey === 'function') {
          this._backing.setKey(name, fresh);
        }
        return fresh;
      }
      const cur = this._keys.get(name);
      if (cur) return cur;
      if (!createIfMissing) return null;
      const fresh = csprngBytes(32);
      this._keys.set(name, fresh);
      return fresh;
    }

    setRootKey(identifier, rootKeyBytes) {
      const name = KeychainCipher.accountKeyName(identifier);
      const rk = cloneU8(rootKeyBytes);
      if (rk.byteLength !== 32) throw new Error('Root key must be 32 bytes');
      this._keys.set(name, rk);
      if (this._backing && typeof this._backing.setKey === 'function') {
        this._backing.setKey(name, rk);
      }
    }

    encrypt(identifier, plaintextBytes) {
      const rootKey = this.getRootKey(identifier, true);
      return KeychainCipher.encryptWithRootKey(rootKey, plaintextBytes);
    }

    decrypt(identifier, envelopeBytes) {
      const rootKey = this.getRootKey(identifier, false);
      if (!rootKey) {
        throw new Error('missing keychain root key for ' + KeychainCipher.accountKeyName(identifier));
      }
      return KeychainCipher.decryptWithRootKey(rootKey, envelopeBytes);
    }

    encryptWire(args = []) {
      const id = typeof args[0] === 'string' ? args[0] : '';
      const rawItems = Array.isArray(args[1]) ? args[1] : args[1] !== undefined ? [args[1]] : [];
      const out = [];
      for (const item of rawItems) {
        let dataBytes = decodeWireBytes(item);
        if (dataBytes === null && typeof item === 'string') {
          dataBytes = UTF8_ENC.encode(item);
        }
        if (dataBytes === null) continue;
        out.push(encodeWireBytes(this.encrypt(id, dataBytes)));
      }
      return out;
    }

    decryptWire(args = []) {
      const id = typeof args[0] === 'string' ? args[0] : '';
      const rawItems = Array.isArray(args[1]) ? args[1] : args[1] !== undefined ? [args[1]] : [];
      const out = [];
      for (const item of rawItems) {
        const envBytes = decodeWireBytes(item);
        if (envBytes === null) continue;
        out.push(encodeWireBytes(this.decrypt(id, envBytes)));
      }
      return out;
    }
  }

  // ==========================================================================
  // 7. BrowserCookieJar (`crates/olaz-net/src/cookies.rs`)
  // ==========================================================================

  const AUTH_DOMAIN = 'https://wpa.zaloapp.com';
  const SESSION_COOKIE_DOMAINS = ['zaloapp.com', 'zalo.me', 'chat.zalo.me'];
  const ZALO_COOKIE_CLEAR_DOMAINS = [
    'zalo.me',
    'zalo.vn',
    'zalo.ai',
    'zaloapp.com',
    'zadn.vn',
    'zdn.vn',
    'z-cdn.me',
    'dlfl.vn',
    'dlfl.me',
    'dlfl.info',
    'flchat.vn',
    'pchat.vn',
    'dlmd.me',
    'mdchat.me',
    'zavi.me',
    'zapps.vn',
    'zing.vn',
    'zingcdn.me',
    'zingmp3.vn',
    'zingmp3.com',
    'zingtv.vn',
  ];

  function normalizeHttpUrl(rawUrl) {
    const s = String(rawUrl || '').trim();
    if (!s) return null;
    let rewritten = s;
    if (/^wss:\/\//i.test(s)) rewritten = 'https://' + s.slice(6);
    else if (/^ws:\/\//i.test(s)) rewritten = 'http://' + s.slice(5);
    try {
      return new URL(rewritten);
    } catch {
      return null;
    }
  }

  function defaultCookiePath(urlPathname) {
    const p = String(urlPathname || '/');
    if (!p.startsWith('/')) return '/';
    const lastSlash = p.lastIndexOf('/');
    if (lastSlash <= 0) return '/';
    return p.slice(0, lastSlash);
  }

  function domainMatches(reqHost, cookieCanonicalDomain, hostOnly) {
    if (hostOnly) return reqHost === cookieCanonicalDomain;
    return reqHost === cookieCanonicalDomain || reqHost.endsWith('.' + cookieCanonicalDomain);
  }

  function pathMatches(reqPath, cookiePath) {
    const rp = reqPath || '/';
    const cp = cookiePath || '/';
    if (rp === cp) return true;
    if (rp.startsWith(cp)) {
      if (cp.endsWith('/')) return true;
      if (rp.charCodeAt(cp.length) === 47 /* '/' */) return true;
    }
    return false;
  }

  function parseSetCookieString(rawHeader, reqUrlObj, nowMs) {
    const raw = String(rawHeader || '').trim();
    if (!raw) return null;
    const parts = raw.split(';');
    const firstEq = parts[0].indexOf('=');
    if (firstEq <= 0) return null;
    const name = parts[0].slice(0, firstEq).trim();
    const value = parts[0].slice(firstEq + 1).trim();
    if (!name) return null;

    let attrDomain = null;
    let attrPath = null;
    let maxAgeSec = null;
    let expiresMs = null;
    let secure = false;
    let httpOnly = false;
    let sameSite = 'unspecified';

    for (let i = 1; i < parts.length; i++) {
      const seg = parts[i].trim();
      if (!seg) continue;
      const eq = seg.indexOf('=');
      const k = (eq >= 0 ? seg.slice(0, eq) : seg).trim().toLowerCase();
      const v = eq >= 0 ? seg.slice(eq + 1).trim() : '';
      if (k === 'domain') {
        if (v) attrDomain = v.replace(/^\.+/, '').toLowerCase();
      } else if (k === 'path') {
        if (v && v.startsWith('/')) attrPath = v;
      } else if (k === 'max-age') {
        const parsed = Number(v);
        if (Number.isFinite(parsed)) maxAgeSec = Math.trunc(parsed);
      } else if (k === 'expires') {
        const t = Date.parse(v);
        if (!Number.isNaN(t)) expiresMs = t;
      } else if (k === 'secure') {
        secure = true;
      } else if (k === 'httponly') {
        httpOnly = true;
      } else if (k === 'samesite') {
        const vl = v.toLowerCase();
        if (vl === 'none') sameSite = 'no_restriction';
        else if (vl === 'lax') sameSite = 'lax';
        else if (vl === 'strict') sameSite = 'strict';
      }
    }

    const reqHost = reqUrlObj.hostname.toLowerCase();
    let canonicalDomain = reqHost;
    let hostOnly = true;
    if (attrDomain) {
      if (!domainMatches(reqHost, attrDomain, false)) {
        return null; // RFC 6265 §5.3: reject cross-domain Set-Cookie
      }
      canonicalDomain = attrDomain;
      hostOnly = false;
    }

    const path = attrPath || defaultCookiePath(reqUrlObj.pathname);
    let expiresAtMs = null;
    let expired = false;
    if (maxAgeSec !== null) {
      if (maxAgeSec <= 0) expired = true;
      else expiresAtMs = nowMs + maxAgeSec * 1000;
    } else if (expiresMs !== null) {
      if (expiresMs <= nowMs) expired = true;
      else expiresAtMs = expiresMs;
    }

    return {
      name,
      value,
      canonicalDomain,
      hostOnly,
      path,
      secure,
      httpOnly,
      sameSite,
      expiresAtMs,
      expired,
    };
  }

  class BrowserCookieJar {
    constructor(onMutate) {
      this._cookies = new Map(); // key: `${canonicalDomain}\0${path}\0${name}`
      this._onMutate = typeof onMutate === 'function' ? onMutate : null;
    }

    static get AUTH_DOMAIN() {
      return AUTH_DOMAIN;
    }

    static get SESSION_COOKIE_DOMAINS() {
      return SESSION_COOKIE_DOMAINS.slice();
    }

    _key(canonicalDomain, path, name) {
      return canonicalDomain + '\0' + path + '\0' + name;
    }

    _notify() {
      if (this._onMutate) {
        try {
          this._onMutate(this);
        } catch {}
      }
    }

    _pruneExpired(nowMs = Date.now()) {
      for (const [k, c] of this._cookies.entries()) {
        if (c.expiresAtMs !== null && c.expiresAtMs <= nowMs) {
          this._cookies.delete(k);
        }
      }
    }

    setAppCookie(zpwSek, nowMs = Date.now()) {
      const val = String(zpwSek === undefined || zpwSek === null ? '' : zpwSek);
      for (const [k, c] of this._cookies.entries()) {
        if (c.name === 'zpw_sek') this._cookies.delete(k);
      }
      if (val) {
        const exp = nowMs + 7 * 86400 * 1000;
        for (const d of SESSION_COOKIE_DOMAINS) {
          const entry = {
            name: 'zpw_sek',
            value: val,
            canonicalDomain: d,
            hostOnly: false,
            path: '/',
            secure: true,
            httpOnly: true,
            sameSite: 'no_restriction',
            expiresAtMs: exp,
          };
          this._cookies.set(this._key(d, '/', 'zpw_sek'), entry);
        }
      }
      this._notify();
    }

    setCookie(name, value, url, domain, nowMs = Date.now()) {
      const trimmedName = String(name || '').trim();
      if (!trimmedName) throw new Error('Cookie name must not be empty');
      const uObj = url ? normalizeHttpUrl(url) : null;
      const rawDom =
        (typeof domain === 'string' && domain.trim()) ||
        (uObj && uObj.hostname) ||
        'zalo.me';
      const cleanDomain = rawDom.trim().replace(/^\.+/, '').toLowerCase();
      if (!cleanDomain) throw new Error('Cookie domain must not be empty');
      const isPlainHttp = Boolean(url && String(url).trim().toLowerCase().startsWith('http://'));
      const entry = {
        name: trimmedName,
        value: String(value === undefined || value === null ? '' : value),
        canonicalDomain: cleanDomain,
        hostOnly: false,
        path: '/',
        secure: !isPlainHttp,
        httpOnly: false,
        sameSite: isPlainHttp ? 'lax' : 'no_restriction',
        expiresAtMs: nowMs + 365 * 86400 * 1000,
      };
      this._cookies.set(this._key(cleanDomain, '/', trimmedName), entry);
      this._notify();
    }

    deleteCookie(urlOrDomain, name) {
      const targetName = String(name || '').trim();
      if (!targetName) return;
      const rawDom = (() => {
        if (!urlOrDomain || !String(urlOrDomain).trim()) return null;
        const s = String(urlOrDomain).trim();
        const u = normalizeHttpUrl(s);
        if (u && u.hostname) return u.hostname.toLowerCase();
        return s.replace(/^\.+/, '').toLowerCase();
      })();

      for (const [k, c] of this._cookies.entries()) {
        if (c.name !== targetName) continue;
        if (!rawDom || domainMatches(rawDom, c.canonicalDomain, false) || domainMatches(c.canonicalDomain, rawDom, false)) {
          this._cookies.delete(k);
        }
      }
      this._notify();
    }

    clearCookies() {
      for (const [k, c] of this._cookies.entries()) {
        const matchesZalo = ZALO_COOKIE_CLEAR_DOMAINS.some(
          (z) => c.canonicalDomain === z || c.canonicalDomain.endsWith('.' + z)
        );
        if (matchesZalo) this._cookies.delete(k);
      }
      this._notify();
    }

    clearAll() {
      this._cookies.clear();
      this._notify();
    }

    applySetCookieHeaders(requestUrl, rawHeadersArray, nowMs = Date.now()) {
      const uObj = normalizeHttpUrl(requestUrl);
      if (!uObj || !Array.isArray(rawHeadersArray) || rawHeadersArray.length === 0) return;
      let mutated = false;
      for (const raw of rawHeadersArray) {
        const parsed = parseSetCookieString(raw, uObj, nowMs);
        if (!parsed) continue;
        const key = this._key(parsed.canonicalDomain, parsed.path, parsed.name);
        if (parsed.expired) {
          if (this._cookies.delete(key)) mutated = true;
          if (parsed.name === 'zpw_sek') {
            for (const d of SESSION_COOKIE_DOMAINS) {
              this._cookies.delete(this._key(d, '/', 'zpw_sek'));
            }
            mutated = true;
          }
          continue;
        }

        if (parsed.name === 'zpw_sek' && parsed.value) {
          const ttlMs = parsed.expiresAtMs !== null ? parsed.expiresAtMs : nowMs + 7 * 86400 * 1000;
          for (const [k, existing] of this._cookies.entries()) {
            if (existing.name === 'zpw_sek') this._cookies.delete(k);
          }
          for (const d of SESSION_COOKIE_DOMAINS) {
            this._cookies.set(this._key(d, '/', 'zpw_sek'), {
              name: 'zpw_sek',
              value: parsed.value,
              canonicalDomain: d,
              hostOnly: false,
              path: '/',
              secure: true,
              httpOnly: true,
              sameSite: 'no_restriction',
              expiresAtMs: ttlMs,
            });
          }
          mutated = true;
          continue;
        }

        this._cookies.set(key, {
          name: parsed.name,
          value: parsed.value,
          canonicalDomain: parsed.canonicalDomain,
          hostOnly: parsed.hostOnly,
          path: parsed.path,
          secure: parsed.secure,
          httpOnly: parsed.httpOnly,
          sameSite: parsed.sameSite,
          expiresAtMs: parsed.expiresAtMs,
        });
        mutated = true;
      }
      if (mutated) this._notify();
    }

    cookieHeaderForUrl(rawUrl, nowMs = Date.now()) {
      this._pruneExpired(nowMs);
      const uObj = normalizeHttpUrl(rawUrl);
      if (!uObj || !uObj.hostname) return '';
      const reqHost = uObj.hostname.toLowerCase();
      const reqPath = uObj.pathname || '/';
      const isHttps = uObj.protocol === 'https:';

      const matched = [];
      for (const c of this._cookies.values()) {
        if (c.secure && !isHttps) continue;
        if (!domainMatches(reqHost, c.canonicalDomain, c.hostOnly)) continue;
        if (!pathMatches(reqPath, c.path)) continue;
        matched.push(c);
      }
      if (matched.length === 0) return '';

      matched.sort((a, b) => {
        if (b.path.length !== a.path.length) return b.path.length - a.path.length;
        if (a.name !== b.name) return a.name < b.name ? -1 : 1;
        if (a.canonicalDomain !== b.canonicalDomain) {
          return a.canonicalDomain < b.canonicalDomain ? -1 : 1;
        }
        return 0;
      });

      const pairs = [];
      for (const c of matched) {
        const pair = c.name + '=' + c.value;
        if (!pairs.includes(pair)) pairs.push(pair);
      }
      return pairs.join('; ');
    }

    getCookies(filter = {}, nowMs = Date.now()) {
      this._pruneExpired(nowMs);
      const f = filter && typeof filter === 'object' ? filter : {};
      const urlObj = f.url ? normalizeHttpUrl(f.url) : null;
      if (f.url && !urlObj) return [];

      const out = [];
      for (const c of this._cookies.values()) {
        if (urlObj) {
          const isHttps = urlObj.protocol === 'https:';
          if (c.secure && !isHttps) continue;
          if (!domainMatches(urlObj.hostname.toLowerCase(), c.canonicalDomain, c.hostOnly)) continue;
          if (!pathMatches(urlObj.pathname || '/', c.path)) continue;
        }
        if (typeof f.name === 'string' && c.name !== f.name) continue;
        if (typeof f.domain === 'string') {
          const fd = f.domain.replace(/^\.+/, '').toLowerCase();
          if (!(c.canonicalDomain === fd || c.canonicalDomain.endsWith('.' + fd))) continue;
        }
        if (typeof f.path === 'string' && !c.path.startsWith(f.path)) continue;
        if (typeof f.secure === 'boolean' && c.secure !== f.secure) continue;
        const isSession = c.expiresAtMs === null;
        if (typeof f.session === 'boolean' && isSession !== f.session) continue;

        const entry = {
          name: c.name,
          value: c.value,
          domain: c.hostOnly ? c.canonicalDomain : '.' + c.canonicalDomain,
          hostOnly: c.hostOnly,
          path: c.path,
          secure: c.secure,
          httpOnly: c.httpOnly,
          session: isSession,
          sameSite: c.sameSite || 'unspecified',
        };
        if (!isSession) {
          entry.expirationDate = c.expiresAtMs / 1000;
        }
        out.push(entry);
      }

      out.sort((a, b) => {
        if (a.domain !== b.domain) return a.domain < b.domain ? -1 : 1;
        if (a.path !== b.path) return a.path < b.path ? -1 : 1;
        if (a.name !== b.name) return a.name < b.name ? -1 : 1;
        return 0;
      });
      return out;
    }

    hasZpwSek(nowMs = Date.now()) {
      this._pruneExpired(nowMs);
      for (const c of this._cookies.values()) {
        if (c.name === 'zpw_sek' && c.value) return true;
      }
      return false;
    }

    handleIpc(channel, args = []) {
      switch (String(channel || '')) {
        case '_electron_set-app-cookie': {
          const zpwSek = typeof args[0] === 'string' ? args[0] : '';
          this.setAppCookie(zpwSek);
          return null;
        }
        case '_electron_set-cookie': {
          if (args[0] && typeof args[0] === 'object' && !Array.isArray(args[0])) {
            const o = args[0];
            if (o.name) {
              this.setCookie(o.name, o.value || '', o.url, o.domain);
            }
          } else if (typeof args[0] === 'string') {
            this.setCookie(args[0], args[1] || '', args[2], args[3]);
          }
          return null;
        }
        case '_electron_clear-cookie': {
          this.clearCookies();
          return null;
        }
        case '_electron_get-cookies':
        case '_electron_get-cookie': {
          return this.getCookies(args[0] || {});
        }
        case '_electron_delete-cookie': {
          if (args.length >= 2) {
            this.deleteCookie(args[0], args[1]);
          } else if (typeof args[0] === 'string') {
            this.deleteCookie(null, args[0]);
          } else if (args[0] && typeof args[0] === 'object') {
            this.deleteCookie(args[0].url || args[0].domain, args[0].name);
          }
          return null;
        }
        default:
          throw new Error('Unsupported cookie IPC channel: ' + channel);
      }
    }

    exportJson(nowMs = Date.now()) {
      this._pruneExpired(nowMs);
      return Array.from(this._cookies.values()).map((c) => Object.assign({}, c));
    }

    importJson(records, nowMs = Date.now()) {
      this._cookies.clear();
      if (!Array.isArray(records)) return;
      for (const r of records) {
        if (!r || typeof r !== 'object' || typeof r.name !== 'string' || typeof r.canonicalDomain !== 'string') {
          continue;
        }
        if (typeof r.expiresAtMs === 'number' && r.expiresAtMs <= nowMs) continue;
        const entry = {
          name: r.name,
          value: String(r.value || ''),
          canonicalDomain: r.canonicalDomain.toLowerCase(),
          hostOnly: Boolean(r.hostOnly),
          path: typeof r.path === 'string' && r.path.startsWith('/') ? r.path : '/',
          secure: Boolean(r.secure),
          httpOnly: Boolean(r.httpOnly),
          sameSite: typeof r.sameSite === 'string' ? r.sameSite : 'unspecified',
          expiresAtMs: typeof r.expiresAtMs === 'number' ? r.expiresAtMs : null,
        };
        this._cookies.set(this._key(entry.canonicalDomain, entry.path, entry.name), entry);
      }
    }
  }

  // ==========================================================================
  // 8. fileNoise & SecureStream (`fs_bridge.rs` & `secure_stream.rs`)
  // ==========================================================================

  const ZALO_NOISE_SIGN = Uint8Array.of(0x07, 0x7a, 0x41, 0x6c, 0x4f, 0x07);
  const ZALO_NOISE_XOR_KEY = 0x93;
  const ZALO_NOISE_XOR_LEN = 100;

  function applyNoiseXorAtOffset(fileOffset, buf) {
    const u8 = buf instanceof Uint8Array ? buf : toU8(buf);
    const off = Math.max(0, Number(fileOffset) || 0);
    if (off >= ZALO_NOISE_XOR_LEN || u8.byteLength === 0) return u8;
    const xorEnd = Math.min(ZALO_NOISE_XOR_LEN - off, u8.byteLength);
    for (let i = 0; i < xorEnd; i++) {
      u8[i] ^= ZALO_NOISE_XOR_KEY;
    }
    return u8;
  }

  function hasNoiseTrailer(bytes) {
    const u8 = toU8(bytes);
    const n = u8.byteLength;
    if (n <= ZALO_NOISE_SIGN.byteLength) return false;
    return ctEq(u8.subarray(n - ZALO_NOISE_SIGN.byteLength), ZALO_NOISE_SIGN);
  }

  function inspectBufferNoise(bytes, checkNoise = true) {
    const u8 = toU8(bytes);
    if (checkNoise && hasNoiseTrailer(u8)) {
      const sigOff = u8.byteLength - ZALO_NOISE_SIGN.byteLength;
      return { logicalLen: sigOff, signatureOffset: sigOff };
    }
    return { logicalLen: u8.byteLength, signatureOffset: null };
  }

  function denoiseBuffer(bytes) {
    const u8 = toU8(bytes);
    if (!hasNoiseTrailer(u8)) return cloneU8(u8);
    const out = u8.slice(0, u8.byteLength - ZALO_NOISE_SIGN.byteLength);
    applyNoiseXorAtOffset(0, out);
    return out;
  }

  function noiseBuffer(bytes) {
    const u8 = toU8(bytes);
    const clean = hasNoiseTrailer(u8) ? denoiseBuffer(u8) : cloneU8(u8);
    applyNoiseXorAtOffset(0, clean);
    return concatU8([clean, ZALO_NOISE_SIGN]);
  }

  function parseCryptoParamBytes(val) {
    if (typeof val === 'string') {
      const trimmed = val.trim();
      if (!trimmed) return null;
      return decodeBase64Forgiving(trimmed);
    }
    return decodeWireBytes(val);
  }

  function decryptSecureBuffer(mode, keyB64OrBytes, ivB64OrBytes, encryptedBytes, opts = {}) {
    const key =
      typeof keyB64OrBytes === 'string'
        ? decodeBase64Forgiving(keyB64OrBytes)
        : toU8(keyB64OrBytes);
    const iv =
      typeof ivB64OrBytes === 'string'
        ? decodeBase64Forgiving(ivB64OrBytes)
        : toU8(ivB64OrBytes);
    const enc = toU8(encryptedBytes);
    if (key.byteLength !== 32) {
      throw new Error('File secure decrypt failed: invalid 32-byte key');
    }

    const normMode = String(mode || '').trim().toLowerCase();
    if (
      normMode === 'aes256ctrlinear' ||
      normMode === 'aes-256-ctr-linear' ||
      normMode === 'ctr-linear' ||
      normMode === 'aes-256-ctr'
    ) {
      if (iv.byteLength !== 16) throw new Error('File secure decrypt failed: invalid 16-byte IV');
      return new Ctr128State(256, key, iv).apply(enc);
    }

    if (
      normMode === 'aes256ctrblock' ||
      normMode === 'aes-256-ctr-block' ||
      normMode === 'ctr-block'
    ) {
      if (iv.byteLength !== 16) throw new Error('File secure decrypt failed: invalid 16-byte IV');
      const rawBlock = opts && typeof opts.blockSize === 'number' ? Math.trunc(opts.blockSize) : 4096;
      const blockSize = Math.max(16, rawBlock);
      const out = new Uint8Array(enc.byteLength);
      let off = 0;
      for (; off + blockSize <= enc.byteLength; off += blockSize) {
        const decChunk = new Ctr128State(256, key, iv).apply(enc.subarray(off, off + blockSize));
        out.set(decChunk, off);
      }
      if (off < enc.byteLength) {
        // `skipOverflow`: trailing `< blockSize` bytes at EOF pass through verbatim.
        out.set(enc.subarray(off), off);
      }
      return out;
    }

    if (
      normMode === 'aes256gcmlinear' ||
      normMode === 'aes-256-gcm-linear' ||
      normMode === 'gcm-linear' ||
      normMode === 'aes-256-gcm'
    ) {
      if (iv.byteLength < 12) throw new Error('File secure decrypt failed: GCM IV < 12 bytes');
      let ct = enc;
      let tag = null;
      if (opts && opts.tag !== undefined && opts.tag !== null) {
        tag = typeof opts.tag === 'string' ? decodeBase64Forgiving(opts.tag) : toU8(opts.tag);
      } else if (opts && typeof opts.tagB64 === 'string') {
        tag = decodeBase64Forgiving(opts.tagB64);
      } else {
        if (enc.byteLength < 16) {
          throw new Error('File secure decrypt failed: missing 16-byte GCM tag');
        }
        ct = enc.subarray(0, enc.byteLength - 16);
        tag = enc.subarray(enc.byteLength - 16);
      }
      return gcmDecryptRaw(256, key, iv, new Uint8Array(0), ct, tag);
    }

    throw new Error('Unsupported SecureStream mode: ' + mode);
  }

  function decryptWithSecureSpec(secureSpec, encryptedBytes) {
    if (!secureSpec || typeof secureSpec !== 'object') return cloneU8(encryptedBytes);
    const secType = secureSpec.type;
    if (secType !== 'e2ee' && secType !== 'pcloud') return cloneU8(encryptedBytes);
    const c = secureSpec.cryptography;
    if (!c || typeof c !== 'object') throw new Error('File secure decrypt failed');
    const key = parseCryptoParamBytes(c.key);
    const iv = parseCryptoParamBytes(c.iv);
    if (!key || key.byteLength !== 32 || !iv || iv.byteLength === 0) {
      throw new Error('File secure decrypt failed');
    }
    const streamType = c.type === undefined || c.type === null ? 'linear' : c.type;
    if (streamType !== 'linear' && streamType !== 'block') {
      throw new Error('File secure decrypt failed');
    }
    if (c.alg === 'aes-256-ctr') {
      if (streamType === 'block') {
        const blockSize =
          c.blockSize === undefined || c.blockSize === null ? 4096 : Math.max(16, Number(c.blockSize));
        if (!Number.isFinite(blockSize)) throw new Error('File secure decrypt failed');
        return decryptSecureBuffer('Aes256CtrBlock', key, iv, encryptedBytes, { blockSize });
      }
      return decryptSecureBuffer('Aes256CtrLinear', key, iv, encryptedBytes);
    }
    if (c.alg === 'aes-256-gcm') {
      if (streamType === 'block' || iv.byteLength < 12) {
        throw new Error('File secure decrypt failed');
      }
      const tag = parseCryptoParamBytes(c.tag);
      if (!tag || tag.byteLength !== 16) throw new Error('File secure decrypt failed');
      return decryptSecureBuffer('Aes256GcmLinear', key, iv, encryptedBytes, { tag });
    }
    throw new Error('File secure decrypt failed');
  }

  // ==========================================================================
  // 9. Database Config Normalization (`crates/olaz-core/src/platform.rs:864-916`)
  // ==========================================================================

  const STALE_DB_MIGRATION_SUFFIXES = [
    'db4-ftu-required',
    'sf-mg-gate',
    'ismigtin',
    'sqlite_m_d',
  ];

  function normalizeDatabaseConfig(rawObj) {
    if (!rawObj || typeof rawObj !== 'object' || Array.isArray(rawObj)) return rawObj;
    const out = {};
    for (const [k, v] of Object.entries(rawObj)) {
      const kl = k.toLowerCase();
      if (
        kl.includes('upgraderequired') ||
        STALE_DB_MIGRATION_SUFFIXES.some((s) => kl === s || kl.endsWith(s))
      ) {
        continue; // drop upgradeRequired & SQLite migration flags so Zalo stays on IndexedDB
      }
      if (kl.endsWith('adp-st')) {
        if (typeof v === 'string') {
          try {
            const parsed = JSON.parse(v);
            if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
              for (const innerK of Object.keys(parsed)) parsed[innerK] = 0;
              out[k] = JSON.stringify(parsed);
              continue;
            }
          } catch {}
          out[k] = v === '0' ? v : 0;
        } else if (v && typeof v === 'object' && !Array.isArray(v)) {
          const inner = {};
          for (const innerK of Object.keys(v)) inner[innerK] = 0;
          out[k] = inner;
        } else {
          out[k] = 0;
        }
        continue;
      }
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        out[k] = normalizeDatabaseConfig(v);
      } else {
        out[k] = v;
      }
    }
    return out;
  }

  // ==========================================================================
  // 10. Browser-Local BigInt RSA-2048 + `crypto.subtle` Polyfill (LAN HTTP)
  // ==========================================================================

  const RSA_CONSTANTS = Object.freeze({
    RSA_PKCS1_PADDING: 1,
    RSA_NO_PADDING: 3,
    RSA_PKCS1_OAEP_PADDING: 4,
    RSA_PKCS1_PSS_PADDING: 6,
  });

  function bigIntToBytes(n, minLen = 0) {
    if (n < 0n) throw new Error('Negative BigInt not supported');
    let hex = n.toString(16);
    if (hex.length & 1) hex = '0' + hex;
    const rawLen = hex === '00' && minLen === 0 ? 1 : hex.length >> 1;
    const outLen = Math.max(minLen, rawLen);
    const out = new Uint8Array(outLen);
    const start = outLen - rawLen;
    for (let i = 0; i < rawLen; i++) {
      out[start + i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function bytesToBigInt(bytes) {
    const u8 = toU8(bytes);
    if (u8.byteLength === 0) return 0n;
    let hex = '';
    for (let i = 0; i < u8.byteLength; i++) {
      const h = u8[i].toString(16);
      hex += h.length === 1 ? '0' + h : h;
    }
    return BigInt('0x' + hex);
  }

  function modPow(base, exp, mod) {
    if (mod === 1n) return 0n;
    let res = 1n;
    let b = ((base % mod) + mod) % mod;
    let e = exp;
    while (e > 0n) {
      if ((e & 1n) === 1n) res = (res * b) % mod;
      e >>= 1n;
      if (e > 0n) b = (b * b) % mod;
    }
    return res;
  }

  function gcdBig(a, b) {
    let x = a < 0n ? -a : a;
    let y = b < 0n ? -b : b;
    while (y !== 0n) {
      const t = x % y;
      x = y;
      y = t;
    }
    return x;
  }

  function modInv(a, m) {
    let m0 = m;
    let x0 = 0n;
    let x1 = 1n;
    let aa = ((a % m) + m) % m;
    while (aa > 1n) {
      const q = aa / m;
      let t = m;
      m = aa % m;
      aa = t;
      t = x0;
      x0 = x1 - q * x0;
      x1 = t;
    }
    if (aa !== 1n) throw new Error('Modular inverse does not exist');
    return x1 < 0n ? x1 + m0 : x1;
  }

  const SMALL_PRIMES = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307,
    311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541,
  ];
  const SMALL_PRIMES_BIG = SMALL_PRIMES.map((p) => BigInt(p));
  const FIXED_MR_BASES = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n];

  function randomOddWithTopBits(bitLen) {
    const byteLen = (bitLen + 7) >>> 3;
    const buf = csprngBytes(byteLen);
    const excessBits = byteLen * 8 - bitLen;
    if (excessBits > 0) {
      buf[0] &= (1 << (8 - excessBits)) - 1;
    }
    const topMask = 1 << (7 - excessBits);
    const secondBitByte = 7 - excessBits - 1;
    buf[0] |= topMask;
    if (secondBitByte >= 0) {
      buf[0] |= 1 << secondBitByte;
    } else if (byteLen > 1) {
      buf[1] |= 0x80;
    }
    buf[byteLen - 1] |= 1;
    return bytesToBigInt(buf);
  }

  function isProbablePrime(n) {
    if (n < 2n) return false;
    if ((n & 1n) === 0n) return n === 2n;
    for (let i = 0; i < SMALL_PRIMES_BIG.length; i++) {
      const p = SMALL_PRIMES_BIG[i];
      if (n === p) return true;
      if (n % p === 0n) return false;
    }
    let d = n - 1n;
    let s = 0;
    while ((d & 1n) === 0n) {
      d >>= 1n;
      s++;
    }
    const nMinus1 = n - 1n;
    for (let i = 0; i < FIXED_MR_BASES.length; i++) {
      const a = FIXED_MR_BASES[i];
      if (a >= n) continue;
      let x = modPow(a, d, n);
      if (x === 1n || x === nMinus1) continue;
      let composite = true;
      for (let r = 1; r < s; r++) {
        x = (x * x) % n;
        if (x === nMinus1) {
          composite = false;
          break;
        }
      }
      if (composite) return false;
    }
    return true;
  }

  function generatePrime(bitLen) {
    while (true) {
      let cand = randomOddWithTopBits(bitLen);
      // Step by 2 across a quick small-prime window so fewer BigInt allocations occur
      for (let step = 0; step < 256; step++) {
        if ((cand - 1n) % 65537n !== 0n) {
          let divBySmall = false;
          // Pre-filter mod 614889782588491410n? Keep simple loop over SMALL_PRIMES_BIG
          for (let i = 0; i < SMALL_PRIMES_BIG.length; i++) {
            if (cand % SMALL_PRIMES_BIG[i] === 0n) {
              divBySmall = true;
              break;
            }
          }
          if (!divBySmall && isProbablePrime(cand)) {
            return cand;
          }
        }
        cand += 2n;
      }
    }
  }

  function generateRsaKeyObject(modulusLength = 2048, publicExponent = 65537n) {
    const bits = Number(modulusLength) || 2048;
    const e = typeof publicExponent === 'bigint' ? publicExponent : BigInt(publicExponent || 65537);
    const pBits = (bits + 1) >>> 1;
    const qBits = bits - pBits;
    while (true) {
      const p = generatePrime(pBits);
      let q = generatePrime(qBits);
      if (p === q) continue;
      const n = p * q;
      if (n.toString(2).length !== bits) continue;
      const phi = (p - 1n) * (q - 1n);
      if (gcdBig(e, phi) !== 1n) continue;
      let primeP = p;
      let primeQ = q;
      if (primeP < primeQ) {
        primeP = q;
        primeQ = p;
      }
      const d = modInv(e, phi);
      const dP = d % (primeP - 1n);
      const dQ = d % (primeQ - 1n);
      const qInv = modInv(primeQ, primeP);
      return { modulusLength: bits, n, e, d, p: primeP, q: primeQ, dP, dQ, qInv };
    }
  }

  function derEncodeLength(len) {
    if (len < 0x80) return Uint8Array.of(len);
    const bytes = [];
    let t = len;
    while (t > 0) {
      bytes.unshift(t & 0xff);
      t >>>= 8;
    }
    return Uint8Array.of(0x80 | bytes.length, ...bytes);
  }

  function derTlv(tag, bodyBytes) {
    const body = toU8(bodyBytes);
    const len = derEncodeLength(body.byteLength);
    const out = new Uint8Array(1 + len.byteLength + body.byteLength);
    out[0] = tag;
    out.set(len, 1);
    out.set(body, 1 + len.byteLength);
    return out;
  }

  function derInteger(big) {
    const bytes = bigIntToBytes(big);
    if (bytes[0] & 0x80) {
      const padded = new Uint8Array(bytes.byteLength + 1);
      padded[0] = 0x00;
      padded.set(bytes, 1);
      return derTlv(0x02, padded);
    }
    return derTlv(0x02, bytes);
  }

  // AlgorithmIdentifier for rsaEncryption OID 1.2.840.113549.1.1.1 + NULL
  const RSA_ALG_ID_DER = Uint8Array.of(
    0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    0x05, 0x00
  );

  function encodeRsaPublicPkcs1Der(keyObj) {
    return derTlv(0x30, concatU8([derInteger(keyObj.n), derInteger(keyObj.e)]));
  }

  function encodeRsaPublicSpkiDer(keyObj) {
    const pkcs1 = encodeRsaPublicPkcs1Der(keyObj);
    const bitStringBody = concatU8([Uint8Array.of(0x00), pkcs1]);
    return derTlv(0x30, concatU8([RSA_ALG_ID_DER, derTlv(0x03, bitStringBody)]));
  }

  function encodeRsaPrivatePkcs1Der(keyObj) {
    return derTlv(
      0x30,
      concatU8([
        derInteger(0n),
        derInteger(keyObj.n),
        derInteger(keyObj.e),
        derInteger(keyObj.d),
        derInteger(keyObj.p),
        derInteger(keyObj.q),
        derInteger(keyObj.dP),
        derInteger(keyObj.dQ),
        derInteger(keyObj.qInv),
      ])
    );
  }

  function encodeRsaPrivatePkcs8Der(keyObj) {
    const pkcs1 = encodeRsaPrivatePkcs1Der(keyObj);
    return derTlv(
      0x30,
      concatU8([derInteger(0n), RSA_ALG_ID_DER, derTlv(0x04, pkcs1)])
    );
  }

  function wrapPem(label, derBytes) {
    const b64 = bytesToBase64(derBytes, false);
    const lines = [];
    for (let i = 0; i < b64.length; i += 64) {
      lines.push(b64.slice(i, i + 64));
    }
    return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
  }

  function unwrapPemOrDer(input) {
    if (input && typeof input === 'object' && typeof input.key !== 'undefined') {
      input = input.key;
    }
    if (typeof input === 'string') {
      const m = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/.exec(input);
      if (m) {
        return { label: m[1], der: decodeBase64Forgiving(m[2].replace(/\s+/g, '')) };
      }
      return { label: '', der: decodeBase64Forgiving(input) };
    }
    return { label: '', der: toU8(input) };
  }

  function readDerNode(bytes, offset) {
    if (offset >= bytes.byteLength) throw new Error('Truncated ASN.1 DER');
    const tag = bytes[offset];
    let p = offset + 1;
    if (p >= bytes.byteLength) throw new Error('Truncated ASN.1 length');
    let len = bytes[p++];
    if (len & 0x80) {
      const numBytes = len & 0x7f;
      if (numBytes === 0 || numBytes > 4 || p + numBytes > bytes.byteLength) {
        throw new Error('Invalid ASN.1 DER length');
      }
      len = 0;
      for (let i = 0; i < numBytes; i++) {
        len = (len << 8) | bytes[p++];
      }
    }
    if (p + len > bytes.byteLength) throw new Error('ASN.1 DER bounds exceeded');
    return {
      tag,
      content: bytes.subarray(p, p + len),
      next: p + len,
    };
  }

  function readDerChildren(seqBytes) {
    const out = [];
    let p = 0;
    while (p < seqBytes.byteLength) {
      const node = readDerNode(seqBytes, p);
      out.push(node);
      p = node.next;
    }
    return out;
  }

  function derNodeToBigInt(node) {
    if (node.tag !== 0x02) throw new Error('Expected ASN.1 INTEGER');
    let c = node.content;
    while (c.byteLength > 1 && c[0] === 0x00) c = c.subarray(1);
    return bytesToBigInt(c);
  }

  function parseRsaPrivateKey(input) {
    if (input && typeof input === 'object' && typeof input.n === 'bigint' && typeof input.d === 'bigint') {
      return input;
    }
    const { der } = unwrapPemOrDer(input);
    const rootNode = readDerNode(der, 0);
    if (rootNode.tag !== 0x30) throw new Error('Invalid RSA private key DER');
    let items = readDerChildren(rootNode.content);
    // PKCS#8 PrivateKeyInfo: version (INT), AlgorithmIdentifier (SEQ), privateKey (OCTET STRING)
    if (items.length >= 3 && items[1].tag === 0x30 && items[2].tag === 0x04) {
      const inner = readDerNode(items[2].content, 0);
      if (inner.tag !== 0x30) throw new Error('Invalid PKCS#8 inner RSA key');
      items = readDerChildren(inner.content);
    }
    if (items.length < 9) throw new Error('Unsupported RSA private key structure');
    const n = derNodeToBigInt(items[1]);
    const e = derNodeToBigInt(items[2]);
    const d = derNodeToBigInt(items[3]);
    const p = derNodeToBigInt(items[4]);
    const q = derNodeToBigInt(items[5]);
    const dP = derNodeToBigInt(items[6]);
    const dQ = derNodeToBigInt(items[7]);
    const qInv = derNodeToBigInt(items[8]);
    return {
      modulusLength: n.toString(2).length,
      n,
      e,
      d,
      p,
      q,
      dP,
      dQ,
      qInv,
    };
  }

  function parseRsaPublicKey(input) {
    if (input && typeof input === 'object' && typeof input.n === 'bigint' && typeof input.e === 'bigint') {
      return input;
    }
    const { der } = unwrapPemOrDer(input);
    const rootNode = readDerNode(der, 0);
    if (rootNode.tag !== 0x30) throw new Error('Invalid RSA public key DER');
    let items = readDerChildren(rootNode.content);
    // SPKI SubjectPublicKeyInfo: AlgorithmIdentifier (SEQ), subjectPublicKey (BIT STRING)
    if (items.length === 2 && items[0].tag === 0x30 && items[1].tag === 0x03) {
      const bs = items[1].content;
      const inner = readDerNode(bs.subarray(1), 0);
      items = readDerChildren(inner.content);
    }
    if (items.length < 2) throw new Error('Unsupported RSA public key structure');
    const n = derNodeToBigInt(items[0]);
    const e = derNodeToBigInt(items[1]);
    return { modulusLength: n.toString(2).length, n, e };
  }

  function mgf1(hashAlg, seedBytes, maskLen) {
    const hLen = hashBytes(hashAlg, new Uint8Array(0)).byteLength;
    const out = new Uint8Array(maskLen);
    let pos = 0;
    for (let counter = 0; pos < maskLen; counter++) {
      const c = new Uint8Array(seedBytes.byteLength + 4);
      c.set(seedBytes, 0);
      const off = seedBytes.byteLength;
      c[off] = (counter >>> 24) & 0xff;
      c[off + 1] = (counter >>> 16) & 0xff;
      c[off + 2] = (counter >>> 8) & 0xff;
      c[off + 3] = counter & 0xff;
      const digest = hashBytes(hashAlg, c);
      const take = Math.min(hLen, maskLen - pos);
      out.set(digest.subarray(0, take), pos);
      pos += take;
    }
    return out;
  }

  function oaepPad(k, msgBytes, hashAlg = 'sha1', labelBytes = new Uint8Array(0)) {
    const lHash = hashBytes(hashAlg, labelBytes);
    const hLen = lHash.byteLength;
    const maxMsgLen = k - 2 * hLen - 2;
    if (msgBytes.byteLength > maxMsgLen) {
      throw new Error('Data too large for RSA-OAEP');
    }
    const dbLen = k - hLen - 1;
    const db = new Uint8Array(dbLen);
    db.set(lHash, 0);
    db[dbLen - msgBytes.byteLength - 1] = 0x01;
    db.set(msgBytes, dbLen - msgBytes.byteLength);

    const seed = csprngBytes(hLen);
    const dbMask = mgf1(hashAlg, seed, dbLen);
    for (let i = 0; i < dbLen; i++) db[i] ^= dbMask[i];

    const seedMask = mgf1(hashAlg, db, hLen);
    const maskedSeed = new Uint8Array(hLen);
    for (let i = 0; i < hLen; i++) maskedSeed[i] = seed[i] ^ seedMask[i];

    const em = new Uint8Array(k);
    em[0] = 0x00;
    em.set(maskedSeed, 1);
    em.set(db, 1 + hLen);
    return em;
  }

  function oaepUnpad(k, em, hashAlg = 'sha1', labelBytes = new Uint8Array(0)) {
    const lHash = hashBytes(hashAlg, labelBytes);
    const hLen = lHash.byteLength;
    if (k < 2 * hLen + 2 || em.byteLength !== k) {
      throw new Error('RSA-OAEP decryption error');
    }
    const y = em[0];
    const maskedSeed = em.subarray(1, 1 + hLen);
    const maskedDb = em.subarray(1 + hLen);
    const seedMask = mgf1(hashAlg, maskedDb, hLen);
    const seed = new Uint8Array(hLen);
    for (let i = 0; i < hLen; i++) seed[i] = maskedSeed[i] ^ seedMask[i];
    const dbMask = mgf1(hashAlg, seed, maskedDb.byteLength);
    const db = new Uint8Array(maskedDb.byteLength);
    for (let i = 0; i < maskedDb.byteLength; i++) db[i] = maskedDb[i] ^ dbMask[i];

    let bad = y !== 0 || !ctEq(db.subarray(0, hLen), lHash) ? 1 : 0;
    let sepIdx = -1;
    for (let i = hLen; i < db.byteLength; i++) {
      const b = db[i];
      if (sepIdx === -1) {
        if (b === 0x01) {
          sepIdx = i;
        } else if (b !== 0x00) {
          bad = 1;
        }
      }
    }
    if (bad || sepIdx === -1) {
      throw new Error('RSA-OAEP decryption error');
    }
    return db.slice(sepIdx + 1);
  }

  function pkcs1v15PadType2(k, msgBytes) {
    if (msgBytes.byteLength > k - 11) {
      throw new Error('Data too large for RSA PKCS#1 v1.5');
    }
    const psLen = k - msgBytes.byteLength - 3;
    const em = new Uint8Array(k);
    em[0] = 0x00;
    em[1] = 0x02;
    let filled = 0;
    while (filled < psLen) {
      const rnd = csprngBytes(psLen - filled + 8);
      for (let i = 0; i < rnd.byteLength && filled < psLen; i++) {
        if (rnd[i] !== 0) em[2 + filled++] = rnd[i];
      }
    }
    em[2 + psLen] = 0x00;
    em.set(msgBytes, 3 + psLen);
    return em;
  }

  function pkcs1v15UnpadType2(em) {
    if (em.byteLength < 11 || em[0] !== 0x00 || em[1] !== 0x02) {
      throw new Error('RSA PKCS#1 decryption error');
    }
    let sepIdx = -1;
    for (let i = 2; i < em.byteLength; i++) {
      if (em[i] === 0x00) {
        sepIdx = i;
        break;
      }
    }
    if (sepIdx < 10) {
      throw new Error('RSA PKCS#1 decryption error');
    }
    return em.slice(sepIdx + 1);
  }

  function encodeRsaKeyComponent(keyObj, encOpts, isPrivate, stringEnc) {
    const opts = encOpts && typeof encOpts === 'object' ? encOpts : {};
    const format = String(opts.format || 'pem').toLowerCase();
    const type = String(opts.type || (isPrivate ? 'pkcs1' : 'spki')).toLowerCase();
    let der;
    let pemLabel;
    if (isPrivate) {
      if (type === 'pkcs8') {
        der = encodeRsaPrivatePkcs8Der(keyObj);
        pemLabel = 'PRIVATE KEY';
      } else {
        der = encodeRsaPrivatePkcs1Der(keyObj);
        pemLabel = 'RSA PRIVATE KEY';
      }
    } else if (type === 'pkcs1') {
      der = encodeRsaPublicPkcs1Der(keyObj);
      pemLabel = 'RSA PUBLIC KEY';
    } else {
      der = encodeRsaPublicSpkiDer(keyObj);
      pemLabel = 'PUBLIC KEY';
    }
    if (format === 'pem') {
      return wrapPem(pemLabel, der);
    }
    if (stringEnc && typeof stringEnc === 'string') {
      return decodeString(encodeOutput(der, stringEnc), stringEnc) || bytesToBase64(der, false);
    }
    return der;
  }

  let prewarmedRsa2048Key = null;
  function getFreshRsa2048Key(modulusLength) {
    const bits = Number(modulusLength) || 2048;
    if (bits === 2048 && prewarmedRsa2048Key) {
      const k = prewarmedRsa2048Key;
      prewarmedRsa2048Key = null;
      return k;
    }
    return generateRsaKeyObject(bits, 65537n);
  }

  function scheduleRsa2048Prewarm() {
    try {
      if (prewarmedRsa2048Key) return;
      if (typeof setTimeout === 'function') {
        const t = setTimeout(() => {
          try {
            if (!prewarmedRsa2048Key) {
              prewarmedRsa2048Key = generateRsaKeyObject(2048, 65537n);
            }
          } catch {}
        }, 120);
        if (t && typeof t.unref === 'function') t.unref();
      }
    } catch {}
  }

  function rsaGenerateKeyPairSync(type, options = {}, encodingMap = null) {
    if (String(type || 'rsa').toLowerCase() !== 'rsa') {
      throw new Error('Unsupported key type: ' + type);
    }
    const opts = options && typeof options === 'object' ? options : {};
    const keyObj = getFreshRsa2048Key(opts.modulusLength || 2048);
    if ((Number(opts.modulusLength) || 2048) === 2048) {
      scheduleRsa2048Prewarm();
    }
    const enc = encodingMap && typeof encodingMap === 'object' ? encodingMap : {};
    const formatEncoded = (bytesOrPem, encSpec) => {
      if (typeof bytesOrPem === 'string') return bytesOrPem;
      if (!encSpec) return bytesOrPem;
      return bytesOrPem instanceof Uint8Array
        ? stringEncodeRsaBytes(bytesOrPem, encSpec)
        : bytesOrPem;
    };
    const publicKey = formatEncoded(
      encodeRsaKeyComponent(keyObj, opts.publicKeyEncoding, false, enc.publicKey),
      enc.publicKey
    );
    const privateKey = formatEncoded(
      encodeRsaKeyComponent(keyObj, opts.privateKeyEncoding, true, enc.privateKey),
      enc.privateKey
    );
    return { publicKey, privateKey };
  }

  function stringEncodeRsaBytes(u8, enc) {
    const norm = String(enc || '').trim().toLowerCase();
    if (!norm) return u8;
    if (norm === 'hex') return bytesToHex(u8);
    if (norm === 'base64') return bytesToBase64(u8, false);
    if (norm === 'base64url') {
      return bytesToBase64(u8, false).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }
    return new TextDecoder().decode(u8);
  }

  function rsaPublicEncrypt(keyOrOpts, paddingOrBuf, dataOpt, encodingOpt) {
    let keyArg = keyOrOpts;
    let padding = RSA_CONSTANTS.RSA_PKCS1_OAEP_PADDING;
    let oaepHash = 'sha1';
    let oaepLabel = new Uint8Array(0);
    let cipherIn;
    let inEnc;
    let outEnc;

    if (typeof dataOpt !== 'undefined') {
      // 4-arg Zalo style: (publicKey, padding, data, { input, output })
      padding = typeof paddingOrBuf === 'number' ? paddingOrBuf : RSA_CONSTANTS.RSA_PKCS1_PADDING;
      cipherIn = dataOpt;
      if (encodingOpt && typeof encodingOpt === 'object') {
        inEnc = encodingOpt.input;
        outEnc = encodingOpt.output;
      }
    } else {
      // 2-arg Node style: (keyOrOpts, buffer)
      if (keyOrOpts && typeof keyOrOpts === 'object' && !(keyOrOpts instanceof Uint8Array)) {
        padding = typeof keyOrOpts.padding === 'number' ? keyOrOpts.padding : RSA_CONSTANTS.RSA_PKCS1_OAEP_PADDING;
        oaepHash = keyOrOpts.oaepHash || 'sha1';
        if (keyOrOpts.oaepLabel) oaepLabel = toU8(keyOrOpts.oaepLabel);
        keyArg = keyOrOpts.key;
      }
      cipherIn = paddingOrBuf;
    }

    const msgBytes = decodeInput(cipherIn, inEnc);
    const pub = parseRsaPublicKey(keyArg);
    const k = Math.ceil(pub.modulusLength / 8);
    let em;
    if (padding === RSA_CONSTANTS.RSA_PKCS1_PADDING) {
      em = pkcs1v15PadType2(k, msgBytes);
    } else if (padding === RSA_CONSTANTS.RSA_PKCS1_OAEP_PADDING) {
      em = oaepPad(k, msgBytes, oaepHash, oaepLabel);
    } else if (padding === RSA_CONSTANTS.RSA_NO_PADDING) {
      if (msgBytes.byteLength !== k) throw new Error('Invalid RSA_NO_PADDING block length');
      em = msgBytes;
    } else {
      throw new Error('Unsupported RSA padding: ' + padding);
    }
    const c = modPow(bytesToBigInt(em), pub.e, pub.n);
    const out = bigIntToBytes(c, k);
    return outEnc ? stringEncodeRsaBytes(out, outEnc) : out;
  }

  function rsaPrivateDecrypt(keyOrOpts, paddingOrBuf, dataOpt, encodingOpt) {
    let keyArg = keyOrOpts;
    let padding = RSA_CONSTANTS.RSA_PKCS1_OAEP_PADDING;
    let oaepHash = 'sha1';
    let oaepLabel = new Uint8Array(0);
    let cipherIn;
    let inEnc;
    let outEnc;

    if (typeof dataOpt !== 'undefined') {
      // 4-arg Zalo style: (privateKey, padding, cipherText, { input, output })
      padding = typeof paddingOrBuf === 'number' ? paddingOrBuf : RSA_CONSTANTS.RSA_PKCS1_PADDING;
      cipherIn = dataOpt;
      if (encodingOpt && typeof encodingOpt === 'object') {
        inEnc = encodingOpt.input;
        outEnc = encodingOpt.output;
      }
    } else {
      // 2-arg Node style: (keyOrOpts, buffer)
      if (keyOrOpts && typeof keyOrOpts === 'object' && !(keyOrOpts instanceof Uint8Array)) {
        padding = typeof keyOrOpts.padding === 'number' ? keyOrOpts.padding : RSA_CONSTANTS.RSA_PKCS1_OAEP_PADDING;
        oaepHash = keyOrOpts.oaepHash || 'sha1';
        if (keyOrOpts.oaepLabel) oaepLabel = toU8(keyOrOpts.oaepLabel);
        keyArg = keyOrOpts.key;
      }
      cipherIn = paddingOrBuf;
    }

    const ctBytes = decodeInput(cipherIn, inEnc);
    const priv = parseRsaPrivateKey(keyArg);
    const k = Math.ceil(priv.modulusLength / 8);
    if (ctBytes.byteLength !== k) {
      throw new Error('Invalid ciphertext length for RSA decryption');
    }
    const c = bytesToBigInt(ctBytes);
    if (c >= priv.n) throw new Error('Ciphertext out of range');
    // Fast CRT exponentiation: m1 = c^dP mod p, m2 = c^dQ mod q
    const m1 = modPow(c % priv.p, priv.dP, priv.p);
    const m2 = modPow(c % priv.q, priv.dQ, priv.q);
    const diff = ((m1 - m2) % priv.p + priv.p) % priv.p;
    const h = (priv.qInv * diff) % priv.p;
    const m = m2 + h * priv.q;
    const em = bigIntToBytes(m, k);

    let pt;
    if (padding === RSA_CONSTANTS.RSA_PKCS1_PADDING) {
      pt = pkcs1v15UnpadType2(em);
    } else if (padding === RSA_CONSTANTS.RSA_PKCS1_OAEP_PADDING) {
      pt = oaepUnpad(k, em, oaepHash, oaepLabel);
    } else if (padding === RSA_CONSTANTS.RSA_NO_PADDING) {
      pt = em;
    } else {
      throw new Error('Unsupported RSA padding: ' + padding);
    }
    return outEnc ? stringEncodeRsaBytes(pt, outEnc) : pt;
  }

  function normSubtleHashName(alg) {
    const raw =
      typeof alg === 'string'
        ? alg
        : alg && typeof alg.name === 'string'
          ? alg.name
          : 'SHA-256';
    const clean = raw.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (clean === 'SHA1') return 'sha1';
    if (clean === 'SHA256') return 'sha256';
    if (clean === 'SHA384') return 'sha384';
    if (clean === 'SHA512') return 'sha512';
    throw new Error('Unsupported digest algorithm: ' + raw);
  }

  function webCryptoHashLabel(short) {
    if (short === 'sha1') return 'SHA-1';
    if (short === 'sha256') return 'SHA-256';
    if (short === 'sha384') return 'SHA-384';
    if (short === 'sha512') return 'SHA-512';
    return short.toUpperCase();
  }

  function toArrayBuffer(u8) {
    const b = toU8(u8);
    return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
  }

  function b64UrlToU8(s) {
    const std = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
    return decodeBase64Forgiving(std);
  }

  function u8ToB64Url(u8) {
    return bytesToBase64(u8, false).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function aesCtrWebCrypto(bits, keyBytes, counter16, counterBitsLength, inputBytes) {
    const iv = cloneU8(toU8(counter16));
    if (iv.byteLength !== 16) throw new Error('AES-CTR counter must be 16 bytes');
    const lenBits = Number(counterBitsLength);
    if (!Number.isInteger(lenBits) || lenBits < 1 || lenBits > 128) {
      throw new Error('Invalid AES-CTR counter length: ' + counterBitsLength);
    }
    const aes = new AesCipher(bits, keyBytes);
    const input = toU8(inputBytes);
    const out = new Uint8Array(input.byteLength);
    const mask = (1n << BigInt(lenBits)) - 1n;
    const invMask = ((1n << 128n) - 1n) ^ mask;
    let full = bytesToBigInt(iv);
    const prefix = full & invMask;
    let ctrVal = full & mask;
    const block = new Uint8Array(16);
    const ks = new Uint8Array(16);
    for (let off = 0; off < input.byteLength; off += 16) {
      const curBig = prefix | ctrVal;
      block.set(bigIntToBytes(curBig, 16), 0);
      aes.encryptBlock(block, ks);
      const take = Math.min(16, input.byteLength - off);
      for (let i = 0; i < take; i++) {
        out[off + i] = input[off + i] ^ ks[i];
      }
      ctrVal = (ctrVal + 1n) & mask;
    }
    return out;
  }

  function hkdfDeriveBytes(hashShort, ikm, salt, info, outByteLen) {
    const hashLen = hashBytes(hashShort, new Uint8Array(0)).byteLength;
    const saltBytes = salt && salt.byteLength > 0 ? salt : new Uint8Array(hashLen);
    const prk = hmacBytes(hashShort, saltBytes, ikm);
    const infoBytes = info || new Uint8Array(0);
    const n = Math.ceil(outByteLen / hashLen);
    if (n > 255) throw new Error('HKDF output length too large');
    const out = new Uint8Array(outByteLen);
    let t = new Uint8Array(0);
    let pos = 0;
    for (let i = 1; i <= n; i++) {
      const msg = new Uint8Array(t.byteLength + infoBytes.byteLength + 1);
      msg.set(t, 0);
      msg.set(infoBytes, t.byteLength);
      msg[t.byteLength + infoBytes.byteLength] = i;
      t = hmacBytes(hashShort, prk, msg);
      const take = Math.min(hashLen, outByteLen - pos);
      out.set(t.subarray(0, take), pos);
      pos += take;
    }
    return out;
  }

  function pbkdf2DeriveBytes(hashShort, passwordBytes, saltBytes, iterations, outByteLen) {
    const hashLen = hashBytes(hashShort, new Uint8Array(0)).byteLength;
    const blocks = Math.ceil(outByteLen / hashLen);
    const out = new Uint8Array(outByteLen);
    const saltBlock = new Uint8Array(saltBytes.byteLength + 4);
    saltBlock.set(saltBytes, 0);
    let pos = 0;
    for (let b = 1; b <= blocks; b++) {
      const off = saltBytes.byteLength;
      saltBlock[off] = (b >>> 24) & 0xff;
      saltBlock[off + 1] = (b >>> 16) & 0xff;
      saltBlock[off + 2] = (b >>> 8) & 0xff;
      saltBlock[off + 3] = b & 0xff;
      let u = hmacBytes(hashShort, passwordBytes, saltBlock);
      const acc = cloneU8(u);
      for (let it = 1; it < iterations; it++) {
        u = hmacBytes(hashShort, passwordBytes, u);
        for (let k = 0; k < hashLen; k++) acc[k] ^= u[k];
      }
      const take = Math.min(hashLen, outByteLen - pos);
      out.set(acc.subarray(0, take), pos);
      pos += take;
    }
    return out;
  }

  function createSubtleCryptoPolyfill() {
    const normAlgObj = (alg) =>
      typeof alg === 'string' ? { name: alg } : Object.assign({}, alg || {});

    const buildCryptoKey = (type, extractable, algorithm, usages, raw, rsa = null) => ({
      type,
      extractable: Boolean(extractable),
      algorithm,
      usages: Array.isArray(usages) ? usages.slice() : [],
      __raw: raw || null,
      __rsa: rsa || null,
    });

    return {
      async digest(algorithm, data) {
        const hashShort = normSubtleHashName(algorithm);
        return toArrayBuffer(hashBytes(hashShort, toU8(data)));
      },

      async importKey(format, keyData, algorithm, extractable, keyUsages) {
        const fmt = String(format || '').toLowerCase();
        const alg = normAlgObj(algorithm);
        const algName = String(alg.name || '').toUpperCase();

        if (algName === 'RSA-OAEP') {
          const hashShort = normSubtleHashName(alg.hash || 'SHA-256');
          const keyAlg = {
            name: 'RSA-OAEP',
            modulusLength: 2048,
            publicExponent: Uint8Array.of(1, 0, 1),
            hash: { name: webCryptoHashLabel(hashShort) },
          };
          if (fmt === 'spki') {
            const rsa = parseRsaPublicKey(toU8(keyData));
            keyAlg.modulusLength = rsa.modulusLength;
            return buildCryptoKey('public', extractable, keyAlg, keyUsages, cloneU8(toU8(keyData)), rsa);
          }
          if (fmt === 'pkcs8') {
            const rsa = parseRsaPrivateKey(toU8(keyData));
            keyAlg.modulusLength = rsa.modulusLength;
            return buildCryptoKey('private', extractable, keyAlg, keyUsages, cloneU8(toU8(keyData)), rsa);
          }
          if (fmt === 'jwk' && keyData && typeof keyData === 'object') {
            const n = bytesToBigInt(b64UrlToU8(keyData.n));
            const e = bytesToBigInt(b64UrlToU8(keyData.e));
            keyAlg.modulusLength = n.toString(2).length;
            if (keyData.d) {
              const p = bytesToBigInt(b64UrlToU8(keyData.p));
              const q = bytesToBigInt(b64UrlToU8(keyData.q));
              const rsa = {
                modulusLength: keyAlg.modulusLength,
                n,
                e,
                d: bytesToBigInt(b64UrlToU8(keyData.d)),
                p,
                q,
                dP: bytesToBigInt(b64UrlToU8(keyData.dp)),
                dQ: bytesToBigInt(b64UrlToU8(keyData.dq)),
                qInv: bytesToBigInt(b64UrlToU8(keyData.qi)),
              };
              return buildCryptoKey('private', extractable, keyAlg, keyUsages, null, rsa);
            }
            const rsa = { modulusLength: keyAlg.modulusLength, n, e };
            return buildCryptoKey('public', extractable, keyAlg, keyUsages, null, rsa);
          }
          throw new Error('Unsupported format for RSA-OAEP importKey: ' + format);
        }

        let rawBytes;
        if (fmt === 'raw') {
          rawBytes = cloneU8(toU8(keyData));
        } else if (fmt === 'jwk' && keyData && typeof keyData === 'object' && keyData.k) {
          rawBytes = b64UrlToU8(keyData.k);
        } else {
          throw new Error('Unsupported key format: ' + format);
        }

        let keyAlg;
        if (algName === 'AES-GCM' || algName === 'AES-CBC' || algName === 'AES-CTR') {
          keyAlg = { name: algName, length: rawBytes.byteLength * 8 };
        } else if (algName === 'HMAC') {
          const hashShort = normSubtleHashName(alg.hash || 'SHA-256');
          keyAlg = {
            name: 'HMAC',
            hash: { name: webCryptoHashLabel(hashShort) },
            length: rawBytes.byteLength * 8,
          };
        } else if (algName === 'PBKDF2' || algName === 'HKDF') {
          keyAlg = { name: algName };
        } else {
          throw new Error('Unsupported algorithm in importKey: ' + algName);
        }

        return buildCryptoKey('secret', extractable, keyAlg, keyUsages, rawBytes);
      },

      async exportKey(format, key) {
        if (!key || !key.extractable) {
          throw new Error('Key is not extractable');
        }
        const fmt = String(format || '').toLowerCase();
        if (fmt === 'raw') {
          if (!key.__raw) throw new Error('Key cannot be exported as raw');
          return toArrayBuffer(key.__raw);
        }
        if (fmt === 'spki' && key.__rsa) {
          return toArrayBuffer(encodeRsaPublicSpkiDer(key.__rsa));
        }
        if (fmt === 'pkcs8' && key.__rsa && key.__rsa.d) {
          return toArrayBuffer(encodeRsaPrivatePkcs8Der(key.__rsa));
        }
        if (fmt === 'jwk') {
          if (key.__raw) {
            return {
              kty: 'oct',
              k: u8ToB64Url(key.__raw),
              ext: true,
              key_ops: key.usages,
            };
          }
        }
        throw new Error('Unsupported exportKey format: ' + format);
      },

      async generateKey(algorithm, extractable, keyUsages) {
        const alg = normAlgObj(algorithm);
        const algName = String(alg.name || '').toUpperCase();
        if (algName === 'AES-GCM' || algName === 'AES-CBC' || algName === 'AES-CTR') {
          const bits = Number(alg.length) || 256;
          if (bits !== 128 && bits !== 192 && bits !== 256) {
            throw new Error('Unsupported AES key length: ' + bits);
          }
          const raw = csprngBytes(bits >>> 3);
          return buildCryptoKey('secret', extractable, { name: algName, length: bits }, keyUsages, raw);
        }
        if (algName === 'HMAC') {
          const hashShort = normSubtleHashName(alg.hash || 'SHA-256');
          const defaultBits = hashShort === 'sha384' || hashShort === 'sha512' ? 1024 : 512;
          const bits = Number(alg.length) || defaultBits;
          const raw = csprngBytes(Math.ceil(bits / 8));
          return buildCryptoKey(
            'secret',
            extractable,
            { name: 'HMAC', hash: { name: webCryptoHashLabel(hashShort) }, length: raw.byteLength * 8 },
            keyUsages,
            raw
          );
        }
        if (algName === 'RSA-OAEP') {
          const hashShort = normSubtleHashName(alg.hash || 'SHA-256');
          const bits = Number(alg.modulusLength) || 2048;
          const exp = alg.publicExponent ? bytesToBigInt(toU8(alg.publicExponent)) : 65537n;
          const rsa = bits === 2048 && exp === 65537n ? getFreshRsa2048Key(2048) : generateRsaKeyObject(bits, exp);
          if (bits === 2048) scheduleRsa2048Prewarm();
          const keyAlg = {
            name: 'RSA-OAEP',
            modulusLength: rsa.modulusLength,
            publicExponent: bigIntToBytes(rsa.e),
            hash: { name: webCryptoHashLabel(hashShort) },
          };
          return {
            publicKey: buildCryptoKey('public', true, keyAlg, keyUsages, encodeRsaPublicSpkiDer(rsa), rsa),
            privateKey: buildCryptoKey('private', extractable, keyAlg, keyUsages, encodeRsaPrivatePkcs8Der(rsa), rsa),
          };
        }
        throw new Error('Unsupported algorithm in generateKey: ' + algName);
      },

      async encrypt(algorithm, key, data) {
        const alg = normAlgObj(algorithm);
        const algName = String(alg.name || key.algorithm.name || '').toUpperCase();
        const pt = toU8(data);
        if (algName === 'AES-GCM') {
          const iv = toU8(alg.iv);
          const aad = alg.additionalData ? toU8(alg.additionalData) : new Uint8Array(0);
          const tagBits = typeof alg.tagLength === 'number' ? alg.tagLength : 128;
          const tagBytes = tagBits >>> 3;
          const { ciphertext, tag } = gcmEncryptRaw(key.__raw.byteLength * 8, key.__raw, iv, aad, pt);
          return toArrayBuffer(concatU8([ciphertext, tag.subarray(0, tagBytes)]));
        }
        if (algName === 'AES-CBC') {
          const iv = toU8(alg.iv);
          const sess = new CipherSession(true, `aes-${key.__raw.byteLength * 8}-cbc`, key.__raw, iv);
          return toArrayBuffer(concatU8([sess.update(pt), sess.finish()]));
        }
        if (algName === 'AES-CTR') {
          return toArrayBuffer(
            aesCtrWebCrypto(key.__raw.byteLength * 8, key.__raw, alg.counter, alg.length, pt)
          );
        }
        if (algName === 'RSA-OAEP') {
          const hashShort = normSubtleHashName(key.algorithm.hash || 'SHA-256');
          const label = alg.label ? toU8(alg.label) : new Uint8Array(0);
          return toArrayBuffer(
            rsaPublicEncrypt(
              { key: key.__rsa, padding: RSA_CONSTANTS.RSA_PKCS1_OAEP_PADDING, oaepHash: hashShort, oaepLabel: label },
              pt
            )
          );
        }
        throw new Error('Unsupported encrypt algorithm: ' + algName);
      },

      async decrypt(algorithm, key, data) {
        const alg = normAlgObj(algorithm);
        const algName = String(alg.name || key.algorithm.name || '').toUpperCase();
        const ctAll = toU8(data);
        if (algName === 'AES-GCM') {
          const iv = toU8(alg.iv);
          const aad = alg.additionalData ? toU8(alg.additionalData) : new Uint8Array(0);
          const tagBits = typeof alg.tagLength === 'number' ? alg.tagLength : 128;
          const tagBytes = tagBits >>> 3;
          if (ctAll.byteLength < tagBytes) throw new Error('Invalid AES-GCM ciphertext');
          const ct = ctAll.subarray(0, ctAll.byteLength - tagBytes);
          const tag = ctAll.subarray(ctAll.byteLength - tagBytes);
          const aes = new AesCipher(key.__raw.byteLength * 8, key.__raw);
          const h = aes.encryptBlock(new Uint8Array(16), new Uint8Array(16));
          const j0 = gcmDeriveJ0(h, iv);
          const expectedFull = gcmComputeTag(aes, h, j0, aad, ct);
          if (!ctEq(expectedFull.subarray(0, tagBytes), tag)) {
            throw new Error('The operation failed for an operation-specific reason');
          }
          const icb = cloneU8(j0);
          inc32BE(icb);
          return toArrayBuffer(gcmGctr(aes, icb, ct));
        }
        if (algName === 'AES-CBC') {
          const iv = toU8(alg.iv);
          const sess = new CipherSession(false, `aes-${key.__raw.byteLength * 8}-cbc`, key.__raw, iv);
          return toArrayBuffer(concatU8([sess.update(ctAll), sess.finish()]));
        }
        if (algName === 'AES-CTR') {
          return toArrayBuffer(
            aesCtrWebCrypto(key.__raw.byteLength * 8, key.__raw, alg.counter, alg.length, ctAll)
          );
        }
        if (algName === 'RSA-OAEP') {
          const hashShort = normSubtleHashName(key.algorithm.hash || 'SHA-256');
          const label = alg.label ? toU8(alg.label) : new Uint8Array(0);
          return toArrayBuffer(
            rsaPrivateDecrypt(
              { key: key.__rsa, padding: RSA_CONSTANTS.RSA_PKCS1_OAEP_PADDING, oaepHash: hashShort, oaepLabel: label },
              ctAll
            )
          );
        }
        throw new Error('Unsupported decrypt algorithm: ' + algName);
      },

      async sign(_algorithm, key, data) {
        const hashShort = normSubtleHashName(key.algorithm.hash || 'SHA-256');
        return toArrayBuffer(hmacBytes(hashShort, key.__raw, toU8(data)));
      },

      async verify(_algorithm, key, signature, data) {
        const hashShort = normSubtleHashName(key.algorithm.hash || 'SHA-256');
        const expected = hmacBytes(hashShort, key.__raw, toU8(data));
        return ctEq(expected, toU8(signature));
      },

      async deriveBits(algorithm, baseKey, length) {
        const alg = normAlgObj(algorithm);
        const algName = String(alg.name || '').toUpperCase();
        const byteLen = Number(length) >>> 3;
        if (algName === 'PBKDF2') {
          const hashShort = normSubtleHashName(alg.hash || 'SHA-256');
          const salt = alg.salt ? toU8(alg.salt) : new Uint8Array(0);
          const iterations = Number(alg.iterations) || 1;
          return toArrayBuffer(pbkdf2DeriveBytes(hashShort, baseKey.__raw, salt, iterations, byteLen));
        }
        if (algName === 'HKDF') {
          const hashShort = normSubtleHashName(alg.hash || 'SHA-256');
          const salt = alg.salt ? toU8(alg.salt) : new Uint8Array(0);
          const info = alg.info ? toU8(alg.info) : new Uint8Array(0);
          return toArrayBuffer(hkdfDeriveBytes(hashShort, baseKey.__raw, salt, info, byteLen));
        }
        throw new Error('Unsupported deriveBits algorithm: ' + algName);
      },

      async deriveKey(algorithm, baseKey, derivedKeyType, extractable, keyUsages) {
        const dAlg = normAlgObj(derivedKeyType);
        const bits = Number(dAlg.length) || 256;
        const derivedBuf = await this.deriveBits(algorithm, baseKey, bits);
        return this.importKey('raw', derivedBuf, dAlg, extractable, keyUsages);
      },
    };
  }

  function installSubtleCryptoPolyfill(targetScope) {
    try {
      const c = targetScope && targetScope.crypto;
      if (!c || c.subtle) return false;
      const poly = createSubtleCryptoPolyfill();
      Object.defineProperty(c, 'subtle', {
        value: poly,
        configurable: true,
        enumerable: true,
      });
      return true;
    } catch {
      return false;
    }
  }

  // ==========================================================================
  // 11. Browser-Local ZDB4.0 / XZ-LZMA2 / BinNet / Read-Only SQLite3 Reader
  // ==========================================================================

  // Pure-JS XZ + LZMA2 stream decompressor (supports ZDB4.0 `.xz` payloads + trailing AES padding)
  const LZMA_NUM_STATES = 12;
  const LZMA_NUM_POS_STATES_MAX = 16;
  const LZMA_LEN_TO_POS_STATES = 4;
  const LZMA_ALIGN_BITS = 4;
  const LZMA_START_POS_MODEL_INDEX = 4;
  const LZMA_END_POS_MODEL_INDEX = 14;
  const LZMA_NUM_FULL_DISTANCES = 128;
  const LZMA_MATCH_MIN_LEN = 2;

  function lzmaInitProbs(arr) {
    arr.fill(1024);
  }

  class LzmaBitTree {
    constructor(bits) {
      this.bits = bits;
      this.probs = new Uint16Array(1 << bits);
      lzmaInitProbs(this.probs);
    }
    reset() {
      lzmaInitProbs(this.probs);
    }
    decode(rc) {
      let m = 1;
      for (let i = 0; i < this.bits; i++) {
        m = (m << 1) | rc.decodeBit(this.probs, m);
      }
      return m - (1 << this.bits);
    }
    reverseDecode(rc) {
      let m = 1;
      let sym = 0;
      for (let i = 0; i < this.bits; i++) {
        const bit = rc.decodeBit(this.probs, m);
        m = (m << 1) | bit;
        sym |= bit << i;
      }
      return sym;
    }
  }

  function lzmaReverseDecodeAt(probs, start, rc, bits) {
    let m = 1;
    let sym = 0;
    for (let i = 0; i < bits; i++) {
      const bit = rc.decodeBit(probs, start + m);
      m = (m << 1) | bit;
      sym |= bit << i;
    }
    return sym;
  }

  class LzmaLenDecoder {
    constructor() {
      this.choice = new Uint16Array(2);
      this.low = Array.from({ length: LZMA_NUM_POS_STATES_MAX }, () => new LzmaBitTree(3));
      this.mid = Array.from({ length: LZMA_NUM_POS_STATES_MAX }, () => new LzmaBitTree(3));
      this.high = new LzmaBitTree(8);
      this.reset();
    }
    reset() {
      lzmaInitProbs(this.choice);
      for (let i = 0; i < LZMA_NUM_POS_STATES_MAX; i++) {
        this.low[i].reset();
        this.mid[i].reset();
      }
      this.high.reset();
    }
    decode(rc, posState) {
      if (rc.decodeBit(this.choice, 0) === 0) {
        return this.low[posState].decode(rc);
      }
      if (rc.decodeBit(this.choice, 1) === 0) {
        return 8 + this.mid[posState].decode(rc);
      }
      return 16 + this.high.decode(rc);
    }
  }

  class LzmaRangeDecoder {
    constructor(buf, start, end) {
      this.buf = buf;
      this.pos = start;
      this.end = end;
      this.range = 0xffffffff;
      this.code = 0;
      if (end - start < 5 || buf[start] !== 0) {
        throw new Error('Invalid LZMA range stream header');
      }
      this.pos = start + 1;
      for (let i = 0; i < 4; i++) {
        this.code = ((this.code << 8) | this.buf[this.pos++]) >>> 0;
      }
    }
    decodeBit(probs, idx) {
      const prob = probs[idx];
      const bound = (this.range >>> 11) * prob;
      let bit;
      if (this.code < bound) {
        this.range = bound >>> 0;
        probs[idx] = (prob + ((2048 - prob) >>> 5)) & 0xffff;
        bit = 0;
      } else {
        this.range = (this.range - bound) >>> 0;
        this.code = (this.code - bound) >>> 0;
        probs[idx] = (prob - (prob >>> 5)) & 0xffff;
        bit = 1;
      }
      if (this.range < 0x01000000) {
        this.range = (this.range << 8) >>> 0;
        const b = this.pos < this.end ? this.buf[this.pos++] : 0;
        this.code = ((this.code << 8) | b) >>> 0;
      }
      return bit;
    }
    decodeDirectBits(numBits) {
      let res = 0;
      for (let i = numBits; i > 0; i--) {
        this.range = (this.range >>> 1) >>> 0;
        const t = ((this.code - this.range) >>> 31) & 1;
        // If code >= range (t === 0), subtract range and set bit 1
        if (t === 0) {
          this.code = (this.code - this.range) >>> 0;
        }
        res = (res << 1) | (1 - t);
        if (this.range < 0x01000000) {
          this.range = (this.range << 8) >>> 0;
          const b = this.pos < this.end ? this.buf[this.pos++] : 0;
          this.code = ((this.code << 8) | b) >>> 0;
        }
      }
      return res >>> 0;
    }
  }

  class Lzma2Decoder {
    constructor(dictSize) {
      this.dictCap = Math.max(4096, Math.min(dictSize || 8 * 1024 * 1024, 128 * 1024 * 1024));
      this.outChunks = [];
      this.totalOut = 0;
      this.lc = 3;
      this.lp = 0;
      this.pb = 2;
      this.state = 0;
      this.rep0 = 0;
      this.rep1 = 0;
      this.rep2 = 0;
      this.rep3 = 0;
      this.isMatch = new Uint16Array(LZMA_NUM_STATES << 4);
      this.isRep = new Uint16Array(LZMA_NUM_STATES);
      this.isRepG0 = new Uint16Array(LZMA_NUM_STATES);
      this.isRepG1 = new Uint16Array(LZMA_NUM_STATES);
      this.isRepG2 = new Uint16Array(LZMA_NUM_STATES);
      this.isRep0Long = new Uint16Array(LZMA_NUM_STATES << 4);
      this.posSlotDecoders = Array.from({ length: LZMA_LEN_TO_POS_STATES }, () => new LzmaBitTree(6));
      this.posDecoders = new Uint16Array(LZMA_NUM_FULL_DISTANCES - LZMA_END_POS_MODEL_INDEX + 16);
      this.posAlignDecoder = new LzmaBitTree(LZMA_ALIGN_BITS);
      this.lenDecoder = new LzmaLenDecoder();
      this.repLenDecoder = new LzmaLenDecoder();
      this.litProbs = null;
      this.dictResetAt = 0;
      // Linear output accumulator simplifies sliding lookback cleanly
      this.buf = new Uint8Array(65536);
      this.len = 0;
    }
    _ensureCap(add) {
      const need = this.len + add;
      if (need <= this.buf.byteLength) return;
      let nextCap = this.buf.byteLength * 2;
      while (nextCap < need) nextCap *= 2;
      const nb = new Uint8Array(nextCap);
      nb.set(this.buf.subarray(0, this.len), 0);
      this.buf = nb;
    }
    _resetDict() {
      this.dictResetAt = this.len;
    }
    _resetState() {
      this.state = 0;
      this.rep0 = 0;
      this.rep1 = 0;
      this.rep2 = 0;
      this.rep3 = 0;
      lzmaInitProbs(this.isMatch);
      lzmaInitProbs(this.isRep);
      lzmaInitProbs(this.isRepG0);
      lzmaInitProbs(this.isRepG1);
      lzmaInitProbs(this.isRepG2);
      lzmaInitProbs(this.isRep0Long);
      lzmaInitProbs(this.posDecoders);
      this.posAlignDecoder.reset();
      for (let i = 0; i < LZMA_LEN_TO_POS_STATES; i++) this.posSlotDecoders[i].reset();
      this.lenDecoder.reset();
      this.repLenDecoder.reset();
      if (this.litProbs) lzmaInitProbs(this.litProbs);
    }
    _setProps(propsByte) {
      if (propsByte >= 225) throw new Error('Invalid LZMA2 properties byte');
      const lc = propsByte % 9;
      const rem = Math.floor(propsByte / 9);
      const lp = rem % 5;
      const pb = Math.floor(rem / 5);
      if (lc + lp > 4 && propsByte > 224) throw new Error('Invalid LZMA lc/lp');
      this.lc = lc;
      this.lp = lp;
      this.pb = pb;
      this.litProbs = new Uint16Array(0x300 << (lc + lp));
      lzmaInitProbs(this.litProbs);
    }
    decodeChunkRaw(bytes) {
      this._ensureCap(bytes.byteLength);
      this.buf.set(bytes, this.len);
      this.len += bytes.byteLength;
    }
    decodeChunkLzma(src, compStart, compEnd, uncompSize) {
      if (!this.litProbs) this._setProps(0x5d);
      this._ensureCap(uncompSize);
      const rc = new LzmaRangeDecoder(src, compStart, compEnd);
      const posMask = (1 << this.pb) - 1;
      const lpMask = (1 << this.lp) - 1;
      const lcShift = 8 - this.lc;
      const targetEnd = this.len + uncompSize;

      while (this.len < targetEnd) {
        const pos = this.len - this.dictResetAt;
        const posState = pos & posMask;
        const stIdx = (this.state << 4) + posState;

        if (rc.decodeBit(this.isMatch, stIdx) === 0) {
          const prevByte = pos > 0 ? this.buf[this.len - 1] : 0;
          const litIdx = ((pos & lpMask) << this.lc) + (prevByte >>> lcShift);
          const litBase = litIdx * 0x300;
          let sym = 1;
          if (this.state >= 7) {
            const matchPos = this.len - this.rep0 - 1;
            let matchByte = matchPos >= this.dictResetAt ? this.buf[matchPos] : 0;
            do {
              const matchBit = (matchByte >>> 7) & 1;
              matchByte = (matchByte << 1) & 0xff;
              const bit = rc.decodeBit(this.litProbs, litBase + ((1 + matchBit) << 8) + sym);
              sym = (sym << 1) | bit;
              if (matchBit !== bit) {
                while (sym < 0x100) {
                  sym = (sym << 1) | rc.decodeBit(this.litProbs, litBase + sym);
                }
                break;
              }
            } while (sym < 0x100);
          } else {
            while (sym < 0x100) {
              sym = (sym << 1) | rc.decodeBit(this.litProbs, litBase + sym);
            }
          }
          this.buf[this.len++] = sym & 0xff;
          if (this.state < 4) this.state = 0;
          else if (this.state < 10) this.state -= 3;
          else this.state -= 6;
        } else {
          let matchLen;
          if (rc.decodeBit(this.isRep, this.state) === 1) {
            if (rc.decodeBit(this.isRepG0, this.state) === 0) {
              if (rc.decodeBit(this.isRep0Long, stIdx) === 0) {
                this.state = this.state < 7 ? 9 : 11;
                const copyFrom = this.len - this.rep0 - 1;
                if (copyFrom < this.dictResetAt) throw new Error('LZMA distance out of bounds');
                this.buf[this.len++] = this.buf[copyFrom];
                continue;
              }
            } else {
              let dist;
              if (rc.decodeBit(this.isRepG1, this.state) === 0) {
                dist = this.rep1;
              } else {
                if (rc.decodeBit(this.isRepG2, this.state) === 0) {
                  dist = this.rep2;
                } else {
                  dist = this.rep3;
                  this.rep3 = this.rep2;
                }
                this.rep2 = this.rep1;
              }
              this.rep1 = this.rep0;
              this.rep0 = dist;
            }
            matchLen = this.repLenDecoder.decode(rc, posState) + LZMA_MATCH_MIN_LEN;
            this.state = this.state < 7 ? 8 : 11;
          } else {
            this.rep3 = this.rep2;
            this.rep2 = this.rep1;
            this.rep1 = this.rep0;
            matchLen = this.lenDecoder.decode(rc, posState) + LZMA_MATCH_MIN_LEN;
            this.state = this.state < 7 ? 7 : 10;
            const lenToPos = Math.min(matchLen - LZMA_MATCH_MIN_LEN, LZMA_LEN_TO_POS_STATES - 1);
            const posSlot = this.posSlotDecoders[lenToPos].decode(rc);
            if (posSlot < LZMA_START_POS_MODEL_INDEX) {
              this.rep0 = posSlot;
            } else {
              const numDirectBits = (posSlot >>> 1) - 1;
              let dist = (2 | (posSlot & 1)) << numDirectBits;
              if (posSlot < LZMA_END_POS_MODEL_INDEX) {
                const start = dist - posSlot;
                dist += lzmaReverseDecodeAt(this.posDecoders, start, rc, numDirectBits);
              } else {
                dist += rc.decodeDirectBits(numDirectBits - LZMA_ALIGN_BITS) << LZMA_ALIGN_BITS;
                dist += this.posAlignDecoder.reverseDecode(rc);
              }
              this.rep0 = dist >>> 0;
            }
          }
          let copySrc = this.len - this.rep0 - 1;
          if (copySrc < this.dictResetAt) throw new Error('LZMA match distance exceeds dictionary');
          for (let i = 0; i < matchLen && this.len < targetEnd; i++) {
            this.buf[this.len++] = this.buf[copySrc++];
          }
        }
      }
    }
    finish() {
      return this.buf.subarray(0, this.len);
    }
  }

  function readXzVli(buf, state) {
    let num = 0n;
    let shift = 0n;
    while (state.pos < buf.byteLength) {
      const b = buf[state.pos++];
      num |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) return Number(num);
      shift += 7n;
      if (shift > 63n) throw new Error('Invalid XZ varint');
    }
    throw new Error('Truncated XZ varint');
  }

  function decompressXzAllowAesTail(xzInput) {
    const buf = toU8(xzInput);
    if (
      buf.byteLength < 24 ||
      buf[0] !== 0xfd ||
      buf[1] !== 0x37 ||
      buf[2] !== 0x7a ||
      buf[3] !== 0x58 ||
      buf[4] !== 0x5a ||
      buf[5] !== 0x00
    ) {
      throw new Error('Invalid XZ stream header');
    }
    const checkType = buf[7] & 0x0f;
    const checkSize =
      checkType === 0 ? 0 : checkType <= 3 ? 4 : checkType <= 6 ? 8 : checkType <= 9 ? 16 : 32;
    const outParts = [];
    let p = 12;
    while (p < buf.byteLength) {
      const hdrSizeByte = buf[p];
      if (hdrSizeByte === 0x00) {
        break; // Reached XZ Index (ignoring trailing AES block padding)
      }
      const hdrSize = (hdrSizeByte + 1) * 4;
      if (p + hdrSize > buf.byteLength) throw new Error('Truncated XZ block header');
      const blockFlags = buf[p + 1];
      const numFilters = (blockFlags & 0x03) + 1;
      const hasCompSize = (blockFlags & 0x40) !== 0;
      const hasUncompSize = (blockFlags & 0x80) !== 0;
      const st = { pos: p + 2 };
      if (hasCompSize) readXzVli(buf, st);
      if (hasUncompSize) readXzVli(buf, st);
      let dictSize = 8 * 1024 * 1024;
      for (let f = 0; f < numFilters; f++) {
        const fid = readXzVli(buf, st);
        const propsLen = readXzVli(buf, st);
        const props = buf.subarray(st.pos, st.pos + propsLen);
        st.pos += propsLen;
        if (fid !== 0x21 || propsLen !== 1) {
          throw new Error('Unsupported XZ block filter id: ' + fid);
        }
        const dp = props[0] & 0x3f;
        dictSize = dp === 40 ? 0xffffffff : (2 | (dp & 1)) << ((dp >>> 1) + 11);
      }
      p += hdrSize;
      const dataStart = p;
      const dec = new Lzma2Decoder(dictSize);
      let lzma2Done = false;
      while (p < buf.byteLength) {
        const ctrl = buf[p++];
        if (ctrl === 0x00) {
          lzma2Done = true;
          break;
        }
        if (ctrl === 0x01 || ctrl === 0x02) {
          if (ctrl === 0x01) dec._resetDict();
          const uLen = ((buf[p++] << 8) | buf[p++]) + 1;
          if (p + uLen > buf.byteLength) throw new Error('Truncated LZMA2 raw chunk');
          dec.decodeChunkRaw(buf.subarray(p, p + uLen));
          p += uLen;
          continue;
        }
        if (ctrl >= 0x80) {
          const uSize = (((ctrl & 0x1f) << 16) | (buf[p++] << 8) | buf[p++]) + 1;
          const cSize = ((buf[p++] << 8) | buf[p++]) + 1;
          const resetMode = (ctrl >>> 5) & 0x03;
          if (resetMode >= 1) dec._resetState();
          if (resetMode >= 2) dec._setProps(buf[p++]);
          if (resetMode === 3) dec._resetDict();
          if (p + cSize > buf.byteLength) throw new Error('Truncated LZMA2 compressed chunk');
          dec.decodeChunkLzma(buf, p, p + cSize, uSize);
          p += cSize;
          continue;
        }
        throw new Error('Invalid LZMA2 control byte: ' + ctrl);
      }
      if (!lzma2Done) throw new Error('Unexpected EOF in LZMA2 stream');
      const compDataLen = p - dataStart;
      const pad = (4 - (compDataLen % 4)) % 4;
      p += pad + checkSize;
      outParts.push(dec.finish());
    }
    return concatU8(outParts);
  }

  function deriveZdb4KeyBytes(privateKey) {
    const key = new Uint8Array(32);
    const src = new TextEncoder().encode(String(privateKey || '').toUpperCase());
    key.set(src.subarray(0, 32), 0);
    return key;
  }

  function decryptZdb4Chunked64k(rawBytes, key32) {
    const CHUNK = 65536;
    const out = new Uint8Array(rawBytes.byteLength);
    const zeroIv = new Uint8Array(16);
    for (let off = 0; off < rawBytes.byteLength; off += CHUNK) {
      const chunkLen = Math.min(CHUNK, rawBytes.byteLength - off);
      const aligned = (chunkLen >>> 4) * 16;
      if (aligned > 0) {
        const sess = new CipherSession(false, 'aes-256-cbc', key32, zeroIv);
        sess.setAutoPadding(false);
        const dec1 = sess.update(rawBytes.subarray(off, off + aligned));
        const dec2 = sess.finish();
        if (dec1.byteLength) out.set(dec1, off);
        if (dec2.byteLength) out.set(dec2, off + dec1.byteLength);
      }
      if (aligned < chunkLen) {
        out.set(rawBytes.subarray(off + aligned, off + chunkLen), off + aligned);
      }
    }
    return out;
  }

  function validateZdb4RelPath(rel) {
    if (!rel || rel.includes('\0') || rel.startsWith('/') || rel.startsWith('\\')) {
      throw new Error('Unsafe or invalid entry path in ZDB4.0 archive');
    }
    const segs = rel.split(/[\\/]+/).filter(Boolean);
    if (segs.length === 0 || segs.some((s) => s === '..')) {
      throw new Error('Path traversal detected in ZDB4.0 archive');
    }
    return segs.join('/');
  }

  function unpackZdb4ArchiveBytes(encInputBytes, privateKey, onProgress) {
    const raw = toU8(encInputBytes);
    if (raw.byteLength < 18) {
      return { result: -1, inner_error: 'Input too small', error_message: 'Input too small', files: [] };
    }
    const key32 = deriveZdb4KeyBytes(privateKey);
    let plaintext = decryptZdb4Chunked64k(raw, key32);
    const hasMagic = (b) =>
      b.byteLength >= 18 &&
      b[0] === 0x5a && b[1] === 0x44 && b[2] === 0x42 && b[3] === 0x34 && b[4] === 0x2e && b[5] === 0x30;
    if (!hasMagic(plaintext) && raw.byteLength > 22) {
      const alt = decryptZdb4Chunked64k(raw.subarray(4), key32);
      if (hasMagic(alt)) plaintext = alt;
    }
    if (!hasMagic(plaintext)) {
      return {
        result: -1,
        inner_error: 'Invalid ZDB4.0 Magic Header',
        error_message: 'Invalid ZDB4.0 Magic Header',
        files: [],
      };
    }
    const dv = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
    const fileCount = dv.getUint32(14, false);
    if (fileCount < 1 || fileCount > 10000) {
      const msg = 'Invalid ZDB4.0 file count: ' + fileCount;
      return { result: -2, inner_error: msg, error_message: msg, files: [] };
    }
    let off = 18;
    const entries = [];
    let totalExpected = 0;
    const td = new TextDecoder();
    for (let i = 0; i < fileCount; i++) {
      if (off + 4 > plaintext.byteLength) {
        return { result: -2, inner_error: 'Truncated file table', error_message: 'Truncated file table', files: [] };
      }
      const nameLen = dv.getUint32(off, false);
      off += 4;
      if (nameLen === 0 || nameLen > 4096 || off + nameLen + 4 > plaintext.byteLength) {
        return {
          result: -2,
          inner_error: 'Truncated or invalid file table entry',
          error_message: 'Truncated or invalid file table entry',
          files: [],
        };
      }
      const rawName = td.decode(plaintext.subarray(off, off + nameLen));
      off += nameLen;
      let relPath;
      try {
        relPath = validateZdb4RelPath(rawName);
      } catch (e) {
        return { result: -3, inner_error: e.message, error_message: e.message, files: [] };
      }
      const uncompSize = dv.getUint32(off, false);
      off += 4;
      totalExpected += uncompSize;
      if (totalExpected > 1024 * 1024 * 1024) {
        return {
          result: -4,
          inner_error: 'Uncompressed ZDB4.0 total size exceeds limit',
          error_message: 'Uncompressed ZDB4.0 total size exceeds limit',
          files: [],
        };
      }
      entries.push({ relPath, rawName, uncompSize });
    }
    let decompressed;
    try {
      decompressed = decompressXzAllowAesTail(plaintext.subarray(off));
    } catch (e) {
      const msg = 'XZ decompression failed: ' + (e && e.message ? e.message : e);
      return { result: -12, inner_error: msg, error_message: msg, files: [] };
    }
    if (decompressed.byteLength < totalExpected) {
      return {
        result: -13,
        inner_error: 'Not all files were extracted from XZ stream',
        error_message: 'Not all files were extracted from XZ stream',
        files: [],
      };
    }
    const SQLITE_HDR = 'SQLite format 3\0';
    let pos = 0;
    const files = [];
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i];
      const slice = decompressed.slice(pos, pos + e.uncompSize);
      pos += e.uncompSize;
      if (e.rawName.toLowerCase().endsWith('.db')) {
        if (slice.byteLength < 16 || td.decode(slice.subarray(0, 16)) !== SQLITE_HDR) {
          const msg = "Extracted .db file '" + e.rawName + "' does not start with SQLite format 3 header";
          return { result: -14, inner_error: msg, error_message: msg, files: [] };
        }
      }
      files.push({ relPath: e.relPath, rawName: e.rawName, data: slice });
      if (typeof onProgress === 'function') {
        try { onProgress(i + 1, entries.length); } catch {}
      }
    }
    return { result: 0, inner_error: '', error_message: '', files };
  }

  // Exact JS port of `crates/olaz-core/src/db_cross.rs::parse_bin_net`
  function parseBinNetBytes(rawArg) {
    let bytes;
    if (rawArg instanceof Uint8Array || rawArg instanceof ArrayBuffer || ArrayBuffer.isView(rawArg)) {
      bytes = toU8(rawArg);
    } else if (Array.isArray(rawArg)) {
      bytes = Uint8Array.from(rawArg);
    } else if (rawArg && Array.isArray(rawArg.data)) {
      bytes = Uint8Array.from(rawArg.data);
    } else {
      return { result: 1, error_message: 'Wrong arguments', inner_error: '', data: {} };
    }
    if (bytes.byteLength === 0) {
      return {
        result: 2,
        error_message: 'Something went wrong while parsing',
        inner_error: 'Empty BinNet',
        data: {},
      };
    }

    const r16LE = (b, o) => b[o] | (b[o + 1] << 8);
    const r32LE = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
    const r32BE = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;

    const parseU16LeBody = (body) => {
      if (body.byteLength === 0) return null;
      let off = 0;
      const map = new Map();
      while (off + 6 <= body.byteLength) {
        const tag = r16LE(body, off);
        const len = r32LE(body, off + 2);
        off += 6;
        if (tag === 0 || tag > 0x0100 || len > body.byteLength - off) return null;
        if (!map.has(tag)) map.set(tag, []);
        map.get(tag).push(body.subarray(off, off + len));
        off += len;
      }
      return off === body.byteLength && map.size > 0 ? map : null;
    };

    const parseU32Core = (buf, le) => {
      if (buf.byteLength < 8) return { err: 'Buffer shorter than TLV header' };
      let off = 0;
      const map = new Map();
      while (off + 8 <= buf.byteLength) {
        const key = le ? r32LE(buf, off) : r32BE(buf, off);
        const len = le ? r32LE(buf, off + 4) : r32BE(buf, off + 4);
        off += 8;
        if (len > buf.byteLength - off) return { err: 'TLV length out of bounds' };
        if (!map.has(key)) map.set(key, []);
        map.get(key).push(buf.subarray(off, off + len));
        off += len;
      }
      if (off !== buf.byteLength && buf.byteLength - off > 8) return { err: 'Trailing bytes' };
      if (map.size === 0) return { err: 'No TLV entries' };
      return { map };
    };

    const EXPECTED_TOP = new Set([1, 2, 3, 4, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b]);
    const EXPECTED_NESTED = new Set([
      0x1e, 0x1f, 0x20, 0x21, 0x22, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31,
      0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x40, 0x41, 0x42, 0x43, 0x44, 0x50, 0x51, 0x52, 0x53,
      0x54, 0x55, 0x56, 0x57, 0x58, 0x5a, 0x65, 0x66, 0x67, 0x68,
    ]);
    const scoreShape = (m) => {
      let score = 0;
      for (const k of m.keys()) {
        if (EXPECTED_TOP.has(k)) score += 6;
        if (EXPECTED_NESTED.has(k)) score += 4;
        if (k >= 1 && k <= 0x80) score += 1;
        if (k === 0 || k > 0x10000) score -= 6;
      }
      return score;
    };

    const parseTlvAny = (buf) => {
      if (buf.byteLength === 0) return { err: 'Empty BinNet' };
      if (buf.byteLength >= 10) {
        const hdrLen = r32LE(buf, 0);
        if (hdrLen === buf.byteLength || hdrLen + 4 === buf.byteLength) {
          const m16 = parseU16LeBody(buf.subarray(4));
          if (m16) return { entries: m16, littleEndian: true, framedU16: true };
          const r32 = parseU32Core(buf.subarray(4), true);
          if (r32.map && scoreShape(r32.map) > 0) {
            return { entries: r32.map, littleEndian: true, framedU16: false };
          }
        }
      }
      const le32 = parseU32Core(buf, true);
      const be32 = parseU32Core(buf, false);
      if (le32.map && be32.map) {
        return scoreShape(be32.map) > scoreShape(le32.map)
          ? { entries: be32.map, littleEndian: false, framedU16: false }
          : { entries: le32.map, littleEndian: true, framedU16: false };
      }
      if (le32.map) return { entries: le32.map, littleEndian: true, framedU16: false };
      if (be32.map) return { entries: be32.map, littleEndian: false, framedU16: false };
      const m16 = parseU16LeBody(buf);
      if (m16) return { entries: m16, littleEndian: true, framedU16: true };
      return { err: le32.err };
    };

    const firstBytes = (tlv, keys) => {
      for (const k of keys) {
        const list = tlv.entries.get(k);
        if (list && list.length > 0) return list[0];
      }
      return null;
    };
    const decodeI32 = (tlv, b) => {
      const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
      if (b.byteLength === 1) return b[0];
      if (b.byteLength === 2) return dv.getInt16(0, tlv.littleEndian);
      if (b.byteLength >= 4) return dv.getInt32(0, tlv.littleEndian);
      return null;
    };
    const getI32 = (tlv, keys) => {
      const b = firstBytes(tlv, keys);
      return b ? decodeI32(tlv, b) : null;
    };
    const getI64 = (tlv, keys) => {
      const b = firstBytes(tlv, keys);
      if (!b) return null;
      if (b.byteLength >= 8) {
        const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
        return Number(dv.getBigInt64(0, tlv.littleEndian));
      }
      return decodeI32(tlv, b);
    };
    const td = new TextDecoder('utf-8', { fatal: true });
    const decodeTextSmart = (raw) => {
      const trimmed = raw.byteLength > 0 && raw[raw.byteLength - 1] === 0 ? raw.subarray(0, raw.byteLength - 1) : raw;
      let hasZero = false;
      for (let i = 0; i < trimmed.byteLength; i++) {
        if (trimmed[i] === 0) { hasZero = true; break; }
      }
      if (!hasZero) {
        try {
          const s = td.decode(trimmed);
          let badCtrl = false;
          for (let i = 0; i < s.length; i++) {
            const c = s.charCodeAt(i);
            if (c < 0x20 && c !== 9 && c !== 10 && c !== 13) { badCtrl = true; break; }
          }
          if (!badCtrl) return s;
        } catch {}
      }
      if (raw.byteLength >= 4 && raw.byteLength % 2 === 0) {
        const units = raw.byteLength >>> 1;
        let zeroHi = 0;
        let out = '';
        for (let i = 0; i < raw.byteLength; i += 2) {
          const lo = raw[i];
          const hi = raw[i + 1];
          if (hi === 0) {
            zeroHi++;
            if ((lo >= 0x20 && lo <= 0x7e) || lo === 9 || lo === 10 || lo === 13) {
              out += String.fromCharCode(lo);
            }
          }
        }
        if (out.length > 0 && zeroHi * 100 >= units * 60) return out;
      }
      return null;
    };
    const getStr = (tlv, keys) => {
      const b = firstBytes(tlv, keys);
      return b ? decodeTextSmart(b) : null;
    };

    const parseProperty = (buf) => {
      const tlv = parseTlvAny(buf);
      if (tlv.err) return null;
      const p = {};
      const size = getI32(tlv, [0x1e, 1]); if (size !== null) p.size = size;
      const subType = getI32(tlv, [0x1f, 2]); if (subType !== null) p.subType = subType;
      const type = getI32(tlv, [0x20, 3]); if (type !== null) p.type = type;
      const ext = getStr(tlv, [0x21, 4]); if (ext !== null) p.ext = ext;
      const color = getI32(tlv, [0x22, 5]); if (color !== null) p.color = color;
      return Object.keys(p).length ? p : null;
    };

    const STR_ATTACH_FIELDS = [
      ['type', [0x28, 1]],
      ['extInfo', [0x2b, 4]],
      ['action', [0x2d, 6]],
      ['params', [0x2e, 7]],
      ['title', [0x2f, 8]],
      ['href', [0x30, 9]],
      ['thumb', [0x31, 10]],
      ['description', [0x32, 11]],
      ['size', [0x33, 12]],
      ['ext', [0x34, 13]],
      ['subType', [0x35, 14]],
      ['color', [0x36, 15]],
      ['property', [0x37, 16]],
      ['dataSource', [0x40, 17]],
      ['data', [0x41, 18]],
      ['remains', [0x42, 19]],
      ['zinstantData', [0x43, 20]],
      ['zinstantMsg', [0x44, 21]],
    ];
    const parseSingleAttach = (tlv) => {
      const o = {};
      for (const [name, keys] of STR_ATTACH_FIELDS) {
        const s = getStr(tlv, keys);
        if (s !== null) o[name] = s;
      }
      const catId = getI32(tlv, [0x29, 2]); if (catId !== null) o.catId = catId;
      const id = getI32(tlv, [0x2a, 3]); if (id !== null) o.id = id;
      const childNumber = getI32(tlv, [0x2c, 5]); if (childNumber !== null) o.childNumber = childNumber;
      return Object.keys(o).length ? o : null;
    };
    const collectAttachs = (blobs, out) => {
      for (const blob of blobs) {
        const tlv = parseTlvAny(blob);
        if (tlv.err) continue;
        let hasHex = false;
        for (const k of tlv.entries.keys()) { if (k >= 0x28 && k <= 0x44) { hasHex = true; break; } }
        if (hasHex) {
          const obj = parseSingleAttach(tlv);
          if (obj) { out.push(obj); continue; }
        }
        const nested = [];
        for (const subList of tlv.entries.values()) {
          for (const sub of subList) {
            const subTlv = parseTlvAny(sub);
            if (!subTlv.err) {
              const obj = parseSingleAttach(subTlv);
              if (obj) nested.push(obj);
            }
          }
        }
        if (nested.length > 0) out.push(...nested);
        else {
          const obj = parseSingleAttach(tlv);
          if (obj) out.push(obj);
        }
      }
    };
    const parseQuote = (buf) => {
      const tlv = parseTlvAny(buf);
      if (tlv.err) return null;
      const q = {};
      const ownerId = getI32(tlv, [0x50, 1]); if (ownerId !== null) q.ownerId = ownerId;
      const cliMsgId = getI64(tlv, [0x51, 2]); if (cliMsgId !== null) q.cliMsgId = cliMsgId;
      const globalMsgId = getI64(tlv, [0x52, 3]); if (globalMsgId !== null) q.globalMsgId = globalMsgId;
      const cliMsgType = getI32(tlv, [0x53, 4]); if (cliMsgType !== null) q.cliMsgType = cliMsgType;
      const ts = getI64(tlv, [0x54, 5]); if (ts !== null) q.ts = ts;
      const ttl = getI64(tlv, [0x55, 6]); if (ttl !== null) q.ttl = ttl;
      const msg = getStr(tlv, [0x56, 7]); if (msg !== null) q.msg = msg;
      const attach = getStr(tlv, [0x57, 8]); if (attach !== null) q.attach = attach;
      const quoteStatus = getStr(tlv, [0x58, 9]); if (quoteStatus !== null) q.quoteStatus = quoteStatus;
      const fromD = getStr(tlv, [0x5a, 10]); if (fromD !== null) q.fromD = fromD;
      return Object.keys(q).length ? q : null;
    };
    const parseSingleMention = (tlv) => {
      const m = {};
      const uid = getI32(tlv, [0x65, 1]); if (uid !== null) m.uid = uid;
      const pos = getI32(tlv, [0x66, 2]); if (pos !== null) m.pos = pos;
      const len = getI32(tlv, [0x67, 3]); if (len !== null) m.len = len;
      const type = getI32(tlv, [0x68, 4]); if (type !== null) m.type = type;
      return Object.keys(m).length ? m : null;
    };
    const collectMentions = (blobs, out) => {
      for (const blob of blobs) {
        const tlv = parseTlvAny(blob);
        if (tlv.err) continue;
        let hasHex = false;
        for (const k of tlv.entries.keys()) { if (k >= 0x65 && k <= 0x68) { hasHex = true; break; } }
        if (hasHex) {
          const obj = parseSingleMention(tlv);
          if (obj) { out.push(obj); continue; }
        }
        const nested = [];
        for (const subList of tlv.entries.values()) {
          for (const sub of subList) {
            const subTlv = parseTlvAny(sub);
            if (!subTlv.err) {
              const obj = parseSingleMention(subTlv);
              if (obj) nested.push(obj);
            }
          }
        }
        if (nested.length > 0) out.push(...nested);
        else {
          const obj = parseSingleMention(tlv);
          if (obj) out.push(obj);
        }
      }
    };

    const tlv = parseTlvAny(bytes);
    if (tlv.err) {
      return { result: 2, error_message: 'Something went wrong while parsing', inner_error: tlv.err, data: {} };
    }

    let sequential = false;
    for (const k of tlv.entries.keys()) { if (k >= 1 && k <= 4) { sequential = true; break; } }
    if (!sequential) {
      let hasHexTop = false;
      for (const k of tlv.entries.keys()) { if (k >= 0x08 && k <= 0x0b) { hasHexTop = true; break; } }
      if (!hasHexTop && tlv.framedU16) {
        const v5 = firstBytes(tlv, [5]);
        if (v5) {
          sequential = v5.byteLength <= 4 && !parseProperty(v5);
        } else {
          sequential = true;
        }
      }
    }

    const data = {};
    const attachs = [];
    const mentions = [];
    if (sequential) {
      const r1 = firstBytes(tlv, [1]); if (r1) { const p = parseProperty(r1); if (p) data.property = p; }
      const b2 = tlv.entries.get(2); if (b2) collectAttachs(b2, attachs);
      const r3 = firstBytes(tlv, [3]); if (r3) { const q = parseQuote(r3); if (q) data.quote = q; }
      const b4 = tlv.entries.get(4); if (b4) collectMentions(b4, mentions);
      const qst = getI32(tlv, [5]); if (qst !== null) data.quoteStatus = qst;
      const ds = getStr(tlv, [6]); if (ds !== null) data.dataSource = ds;
      const d = getStr(tlv, [7]); if (d !== null) data.data = d;
    } else {
      const r5 = firstBytes(tlv, [0x05]); if (r5) { const p = parseProperty(r5); if (p) data.property = p; }
      const b6 = tlv.entries.get(0x06); if (b6) collectAttachs(b6, attachs);
      const r7 = firstBytes(tlv, [0x07]); if (r7) { const q = parseQuote(r7); if (q) data.quote = q; }
      const b8 = tlv.entries.get(0x08); if (b8) collectMentions(b8, mentions);
      const qst = getI32(tlv, [0x09]); if (qst !== null) data.quoteStatus = qst;
      const ds = getStr(tlv, [0x0a]); if (ds !== null) data.dataSource = ds;
      const d = getStr(tlv, [0x0b]); if (d !== null) data.data = d;
    }
    if (attachs.length > 0) data.attachs = attachs;
    if (mentions.length > 0) data.mentions = mentions;
    return { result: 0, error_message: '', inner_error: '', data };
  }

  // Pure-JS Read-Only SQLite 3 B-Tree File Reader for Backup Restoration
  class Sql3ReadOnlyDb {
    constructor(dbBytes) {
      const u8 = toU8(dbBytes);
      const td = new TextDecoder();
      if (u8.byteLength < 100 || td.decode(u8.subarray(0, 16)) !== 'SQLite format 3\0') {
        throw new Error('SQLITE_NOTADB: file is not a database');
      }
      this.u8 = u8;
      this.dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
      const rawPs = this.dv.getUint16(16, false);
      this.pageSize = rawPs === 1 ? 65536 : rawPs;
      this.reserved = u8[20];
      this.usableSize = this.pageSize - this.reserved;
      this.tables = new Map();
      this._loadSchema();
    }
    _readVarint(buf, posObj) {
      let val = 0n;
      for (let i = 0; i < 8; i++) {
        const b = buf[posObj.p++];
        val = (val << 7n) | BigInt(b & 0x7f);
        if ((b & 0x80) === 0) return Number(val);
      }
      const b8 = buf[posObj.p++];
      val = (val << 8n) | BigInt(b8);
      return Number(BigInt.asIntN(64, val));
    }
    _readSignedBe(off, len) {
      let v = 0n;
      for (let i = 0; i < len; i++) {
        v = (v << 8n) | BigInt(this.u8[off + i]);
      }
      const bits = BigInt(len * 8);
      return Number(BigInt.asIntN(Number(bits), v));
    }
    _extractPayload(start, payloadSize) {
      const X = this.usableSize - 35;
      if (payloadSize <= X) {
        return this.u8.subarray(start, start + payloadSize);
      }
      const M = Math.floor(((this.usableSize - 12) * 32) / 255) - 23;
      const K = M + ((payloadSize - M) % (this.usableSize - 4));
      const localLen = K <= X ? K : M;
      const out = new Uint8Array(payloadSize);
      out.set(this.u8.subarray(start, start + localLen), 0);
      let written = localLen;
      let ovPage = this.dv.getUint32(start + localLen, false);
      while (written < payloadSize && ovPage > 0) {
        const base = (ovPage - 1) * this.pageSize;
        const nextPage = this.dv.getUint32(base, false);
        const take = Math.min(this.usableSize - 4, payloadSize - written);
        out.set(this.u8.subarray(base + 4, base + 4 + take), written);
        written += take;
        ovPage = nextPage;
      }
      return out;
    }
    _decodeRecord(payload, rowId) {
      let pos = 0;
      const readVar = () => {
        const st = { p: pos };
        const v = this._readVarint(payload, st);
        pos = st.p;
        return v;
      };
      const hdrSize = readVar();
      const hdrEnd = hdrSize;
      const types = [];
      while (pos < hdrEnd) {
        types.push(readVar());
      }
      let dataOff = hdrEnd;
      const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
      const td = new TextDecoder();
      const vals = [];
      for (let i = 0; i < types.length; i++) {
        const st = types[i];
        if (st === 0) vals.push(null);
        else if (st === 1) { vals.push(dv.getInt8(dataOff)); dataOff += 1; }
        else if (st === 2) { vals.push(dv.getInt16(dataOff, false)); dataOff += 2; }
        else if (st === 3) {
          let v = (payload[dataOff] << 16) | (payload[dataOff + 1] << 8) | payload[dataOff + 2];
          if (v & 0x800000) v |= ~0xffffff;
          vals.push(v); dataOff += 3;
        } else if (st === 4) { vals.push(dv.getInt32(dataOff, false)); dataOff += 4; }
        else if (st === 5) {
          let hi = dv.getInt16(dataOff, false);
          let lo = dv.getUint32(dataOff + 2, false);
          vals.push(hi * 4294967296 + lo); dataOff += 6;
        } else if (st === 6) {
          vals.push(Number(dv.getBigInt64(dataOff, false))); dataOff += 8;
        } else if (st === 7) { vals.push(dv.getFloat64(dataOff, false)); dataOff += 8; }
        else if (st === 8) vals.push(0);
        else if (st === 9) vals.push(1);
        else if (st >= 12 && st % 2 === 0) {
          const len = (st - 12) >>> 1;
          vals.push(payload.slice(dataOff, dataOff + len));
          dataOff += len;
        } else if (st >= 13 && st % 2 === 1) {
          const len = (st - 13) >>> 1;
          vals.push(td.decode(payload.subarray(dataOff, dataOff + len)));
          dataOff += len;
        } else {
          vals.push(null);
        }
      }
      return { rowId, vals };
    }
    _scanTableBtree(pageNum, outRows) {
      if (pageNum < 1) return;
      const base = (pageNum - 1) * this.pageSize;
      const hdr = pageNum === 1 ? base + 100 : base;
      const type = this.u8[hdr];
      const numCells = this.dv.getUint16(hdr + 3, false);
      const cellPtrStart = hdr + (type === 0x05 ? 12 : 8);
      if (type === 0x05) {
        const rightChild = this.dv.getUint32(hdr + 8, false);
        for (let i = 0; i < numCells; i++) {
          const cellOff = base + this.dv.getUint16(cellPtrStart + i * 2, false);
          const leftChild = this.dv.getUint32(cellOff, false);
          this._scanTableBtree(leftChild, outRows);
        }
        this._scanTableBtree(rightChild, outRows);
        return;
      }
      if (type === 0x0d) {
        for (let i = 0; i < numCells; i++) {
          const cellOff = base + this.dv.getUint16(cellPtrStart + i * 2, false);
          const posObj = { p: cellOff };
          const payloadSize = this._readVarint(this.u8, posObj);
          const rowId = this._readVarint(this.u8, posObj);
          const payload = this._extractPayload(posObj.p, payloadSize);
          outRows.push(this._decodeRecord(payload, rowId));
        }
      }
    }
    _parseCreateTableSql(sql) {
      const s = String(sql || '');
      const open = s.indexOf('(');
      const close = s.lastIndexOf(')');
      if (open < 0 || close <= open) return { cols: [], pkIdx: -1 };
      const body = s.slice(open + 1, close);
      const defs = [];
      let depth = 0;
      let cur = '';
      let inQuote = '';
      for (let i = 0; i < body.length; i++) {
        const ch = body[i];
        if (inQuote) {
          cur += ch;
          if (ch === inQuote) inQuote = '';
          continue;
        }
        if (ch === '"' || ch === "'" || ch === '`') {
          inQuote = ch;
          cur += ch;
        } else if (ch === '(') {
          depth++;
          cur += ch;
        } else if (ch === ')') {
          depth = Math.max(0, depth - 1);
          cur += ch;
        } else if (ch === ',' && depth === 0) {
          defs.push(cur.trim());
          cur = '';
        } else {
          cur += ch;
        }
      }
      if (cur.trim()) defs.push(cur.trim());
      const cols = [];
      let pkIdx = -1;
      for (const def of defs) {
        if (/^(PRIMARY\s+KEY|UNIQUE|CHECK|FOREIGN\s+KEY|CONSTRAINT)\b/i.test(def)) continue;
        const m = /^(?:"([^"]+)"|`([^`]+)`|\[([^\]]+)\]|([A-Za-z_][A-Za-z0-9_$]*))/.exec(def);
        if (!m) continue;
        const colName = m[1] || m[2] || m[3] || m[4];
        if (/INTEGER\s+PRIMARY\s+KEY/i.test(def)) pkIdx = cols.length;
        cols.push(colName);
      }
      return { cols, pkIdx };
    }
    _loadSchema() {
      const rawSchema = [];
      this._scanTableBtree(1, rawSchema);
      for (const r of rawSchema) {
        const [type, name, _tblName, rootpage, sql] = r.vals;
        if (type === 'table' && typeof name === 'string' && rootpage > 0) {
          const { cols, pkIdx } = this._parseCreateTableSql(sql);
          this.tables.set(name.toLowerCase(), { name, rootpage, cols, pkIdx, cachedRows: null });
        }
      }
    }
    _getTableRows(tableName) {
      const meta = this.tables.get(String(tableName || '').toLowerCase());
      if (!meta) return [];
      if (meta.cachedRows) return meta.cachedRows;
      const raw = [];
      this._scanTableBtree(meta.rootpage, raw);
      const rows = raw.map(({ rowId, vals }) => {
        const obj = {};
        for (let i = 0; i < meta.cols.length; i++) {
          let v = i < vals.length ? vals[i] : null;
          if (i === meta.pkIdx && v === null) v = rowId;
          obj[meta.cols[i]] = v;
        }
        return obj;
      });
      meta.cachedRows = rows;
      return rows;
    }
    _getColCaseInsensitive(row, colName) {
      if (Object.prototype.hasOwnProperty.call(row, colName)) return row[colName];
      const lower = colName.toLowerCase();
      for (const k of Object.keys(row)) {
        if (k.toLowerCase() === lower) return row[k];
      }
      return undefined;
    }
    _matchWhere(row, whereClause, params, pIdxRef) {
      if (!whereClause || !whereClause.trim()) return true;
      // Strip optional prefix alias e.g. `chats.ts` -> `ts`
      const parts = whereClause.split(/\s+AND\s+/i);
      for (const rawPart of parts) {
        let part = rawPart.trim();
        while (part.startsWith('(') && part.endsWith(')') && part.length > 3) {
          part = part.slice(1, -1).trim();
        }
        if (!part) continue;
        const resolveOperand = (tok) => {
          const t = tok.trim();
          if (t === '?' || t === '(?)') {
            return params[pIdxRef.idx++];
          }
          if ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"'))) {
            return t.slice(1, -1);
          }
          if (/^-?\d+(\.\d+)?$/.test(t)) return Number(t);
          return this._getColCaseInsensitive(row, t.replace(/^[A-Za-z_][A-Za-z0-9_]*\./, ''));
        };

        let m;
        if ((m = /^([A-Za-z0-9_.]+)\s+(?:IS\s+NOT|NOT)\s+NULL$/i.exec(part))) {
          const v = this._getColCaseInsensitive(row, m[1].replace(/^[^.]+\./, ''));
          if (v === null || v === undefined) return false;
        } else if ((m = /^([A-Za-z0-9_.]+)\s+(?:IS\s+)?NULL$/i.exec(part))) {
          const v = this._getColCaseInsensitive(row, m[1].replace(/^[^.]+\./, ''));
          if (v !== null && v !== undefined) return false;
        } else if ((m = /^([A-Za-z0-9_.]+)\s+NOT\s+IN\s*\(([^)]*)\)$/i.exec(part))) {
          const v = this._getColCaseInsensitive(row, m[1].replace(/^[^.]+\./, ''));
          const inner = m[2].trim();
          let list = [];
          if (inner === '?') {
            const pv = params[pIdxRef.idx++];
            list = Array.isArray(pv)
              ? pv.map(String)
              : String(pv == null ? '' : pv).split(',').map((s) => s.trim()).filter(Boolean);
          } else {
            list = inner.split(',').map((s) => s.trim().replace(/^["']|["']$/g, '')).filter(Boolean);
          }
          if (list.length > 0 && list.includes(String(v))) return false;
        } else if ((m = /^([A-Za-z0-9_.]+)\s*(<=|>=|!=|<>|=|<|>)\s*(.+)$/.exec(part))) {
          const colVal = this._getColCaseInsensitive(row, m[1].replace(/^[^.]+\./, ''));
          const op = m[2];
          const rhs = resolveOperand(m[3]);
          if (colVal === null || colVal === undefined) return false;
          if (op === '=') {
            if (colVal != rhs && String(colVal) !== String(rhs)) return false;
          } else if (op === '!=' || op === '<>') {
            if (colVal == rhs || String(colVal) === String(rhs)) return false;
          } else if (op === '<=') {
            if (!(Number(colVal) <= Number(rhs))) return false;
          } else if (op === '>=') {
            if (!(Number(colVal) >= Number(rhs))) return false;
          } else if (op === '<') {
            if (!(Number(colVal) < Number(rhs))) return false;
          } else if (op === '>') {
            if (!(Number(colVal) > Number(rhs))) return false;
          }
        }
      }
      return true;
    }
    executeSql(sql, params = []) {
      const clean = String(sql || '').replace(/\s+/g, ' ').trim();
      if (/^CREATE\s+/i.test(clean) || /^PRAGMA\s+/i.test(clean)) return [];

      // Special Format-0 inner join query: SELECT chats.* FROM chats INNER JOIN (SELECT ownerId, MAX(ts) as maxTs from chats WHERE ... GROUP BY ownerId) ...
      const joinM = /^SELECT\s+chats\.\*\s+FROM\s+chats\s+INNER\s+JOIN\s+\(SELECT\s+ownerId,\s*MAX\(ts\)\s+as\s+maxTs\s+from\s+chats(?:\s+WHERE\s+(.+?))?\s+GROUP\s+BY\s+ownerId\)/i.exec(clean);
      if (joinM) {
        const whereSub = joinM[1] || '';
        const filtered = this._getTableRows('chats').filter((r) =>
          this._matchWhere(r, whereSub, params, { idx: 0 })
        );
        const latestMap = new Map();
        for (const r of filtered) {
          const oid = r.ownerId;
          const cur = latestMap.get(oid);
          if (!cur || Number(r.ts) > Number(cur.ts)) latestMap.set(oid, r);
        }
        return Array.from(latestMap.values()).sort((a, b) => Number(b.ts) - Number(a.ts));
      }

      const selM = /^SELECT\s+(DISTINCT\s+)?(.+?)\s+FROM\s+([A-Za-z0-9_]+)(?:\s+WHERE\s+(.+?))?(?:\s+ORDER\s+BY\s+([A-Za-z0-9_.]+)(?:\s+(ASC|DESC))?)?(?:\s+LIMIT\s+(\(\?\)|\?|\d+))?$/i.exec(clean);
      if (!selM) return [];
      const isDistinct = Boolean(selM[1]);
      const colsExpr = selM[2].trim();
      const table = selM[3].trim();
      const whereStr = selM[4] || '';
      const orderCol = selM[5] ? selM[5].replace(/^[^.]+\./, '') : null;
      const orderDesc = selM[6] ? selM[6].toUpperCase() === 'DESC' : false;
      const limitToken = selM[7] || null;

      // IMPORTANT: parameter order in SQL is WHERE params followed by LIMIT param!
      let rows = this._getTableRows(table);
      const pIdxRef = { idx: 0 };
      if (whereStr) {
        rows = rows.filter((r) => {
          const snap = pIdxRef.idx;
          const ok = this._matchWhere(r, whereStr, params, { idx: snap });
          return ok;
        });
        // Advance parameter index by number of `?` placeholders consumed in WHERE
        const qCount = (whereStr.match(/\?/g) || []).length;
        pIdxRef.idx += qCount;
      }

      if (/^count\(\*\)\s+as\s+([A-Za-z0-9_]+)$/i.test(colsExpr)) {
        const alias = /^count\(\*\)\s+as\s+([A-Za-z0-9_]+)$/i.exec(colsExpr)[1];
        return [{ [alias]: rows.length }];
      }

      if (orderCol) {
        rows = rows.slice().sort((a, b) => {
          const va = Number(this._getColCaseInsensitive(a, orderCol) || 0);
          const vb = Number(this._getColCaseInsensitive(b, orderCol) || 0);
          return orderDesc ? vb - va : va - vb;
        });
      }

      if (limitToken) {
        const lim =
          limitToken === '?' || limitToken === '(?)'
            ? Number(params[pIdxRef.idx++])
            : Number(limitToken);
        if (Number.isFinite(lim) && lim >= 0) rows = rows.slice(0, lim);
      }

      if (colsExpr === '*') {
        return rows.map((r) => Object.assign({}, r));
      }

      const wantCols = colsExpr.split(',').map((c) => c.trim());
      let out = rows.map((r) => {
        const obj = {};
        for (const c of wantCols) {
          obj[c] = this._getColCaseInsensitive(r, c);
        }
        return obj;
      });
      if (isDistinct && wantCols.length === 1) {
        const seen = new Set();
        const c = wantCols[0];
        out = out.filter((r) => {
          const key = String(r[c]);
          if (seen.has(key)) return false;
          seen.add(key);
          return true;
        });
      }
      return out;
    }
  }

  // ==========================================================================
  // Export Global & CommonJS
  // ==========================================================================

  const core = {
    ctEq,
    toU8,
    cloneU8,
    concatU8,
    bytesToBase64,
    decodeBase64Forgiving,
    bytesToHex,
    hexToBytesNode,
    encodeWireBytes,
    encodeWireArrayBuffer,
    wireUndefined,
    decodeWireBytes,
    decodeString,
    decodeInput,
    encodeOutput,
    csprngBytes,
    AesCipher,
    Ctr128State,
    gcmEncryptRaw,
    gcmDecryptRaw,
    aes256CbcPkcs7,
    hashBytes,
    hmacBytes,
    hkdfSha256,
    RSA_CONSTANTS,
    rsaGenerateKeyPairSync,
    rsaPublicEncrypt,
    rsaPrivateDecrypt,
    createSubtleCryptoPolyfill,
    installSubtleCryptoPolyfill,
    decompressXzAllowAesTail,
    unpackZdb4ArchiveBytes,
    parseBinNetBytes,
    Sql3ReadOnlyDb,
    CryptoBridge,
    SAFE_STORAGE_KEY_STR,
    SAFE_STORAGE_KEY,
    SAFE_STORAGE_IV,
    SafeStorage,
    KEYCHAIN_VERSION,
    KEYCHAIN_MIN_LEN,
    KeychainCipher,
    BrowserCookieJar,
    ZALO_COOKIE_CLEAR_DOMAINS,
    ZALO_NOISE_SIGN,
    ZALO_NOISE_XOR_KEY,
    ZALO_NOISE_XOR_LEN,
    applyNoiseXorAtOffset,
    hasNoiseTrailer,
    inspectBufferNoise,
    denoiseBuffer,
    noiseBuffer,
    decryptSecureBuffer,
    decryptWithSecureSpec,
    normalizeDatabaseConfig,
  };

  installSubtleCryptoPolyfill(root);

  root.__olazWebCryptoCore = core;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = core;
  }
}

initializeSessionCryptoCore(
  typeof globalThis !== 'undefined' ? globalThis : typeof self !== 'undefined' ? self : this
);
