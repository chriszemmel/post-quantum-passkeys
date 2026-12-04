// Just enough CBOR to read a COSE_Key (RFC 9052) and write one: the format
// WebAuthn libraries store a credential's public key in.

/** Decode one CBOR map of int/bytes/text values. Throws on anything else. */
export function decodeCoseKey(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError("COSE key must be a Uint8Array");
  let o = 0;
  const arg = (info) => {
    if (info < 24) return info;
    const len = { 24: 1, 25: 2, 26: 4 }[info];
    if (!len || o + len > bytes.length) throw new TypeError("unsupported or truncated CBOR length");
    let v = 0;
    for (let i = 0; i < len; i++) v = v * 256 + bytes[o++];
    return v;
  };
  const item = () => {
    if (o >= bytes.length) throw new TypeError("truncated CBOR");
    const head = bytes[o++], major = head >> 5, v = arg(head & 31);
    if (major === 0) return v;
    if (major === 1) return -1 - v;
    if (major === 2 || major === 3) {
      if (o + v > bytes.length) throw new TypeError("truncated CBOR string");
      const s = bytes.slice(o, o + v);
      o += v;
      return major === 2 ? s : new TextDecoder().decode(s);
    }
    throw new TypeError("unsupported CBOR item in COSE key");
  };
  const head = bytes[o++];
  if (head >> 5 !== 5) throw new TypeError("COSE key is not a CBOR map");
  const size = arg(head & 31), map = new Map();
  for (let i = 0; i < size; i++) {
    const k = item();
    if (typeof k !== "number" || map.has(k)) throw new TypeError("bad or duplicate COSE key label");
    map.set(k, item());
  }
  if (o !== bytes.length) throw new TypeError("trailing bytes after COSE key");
  return map;
}

/** The uncompressed point of an EC2 / P-256 / ES256 COSE key, else null. */
export function p256Point(map) {
  const x = map.get(-2), y = map.get(-3);
  if (map.get(1) !== 2 || map.get(-1) !== 1 || map.get(3) !== -7) return null;
  if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) return null;
  const pt = new Uint8Array(65);
  pt[0] = 4; pt.set(x, 1); pt.set(y, 33);
  return pt;
}

/** COSE_Key {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y} for a point. */
export function encodeP256(point) {
  return new Uint8Array([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, ...point.subarray(1, 33), 0x22, 0x58, 0x20, ...point.subarray(33)]);
}

// CBOR head: major type and argument, shortest form.
function head(major, n) {
  if (n < 24) return [(major << 5) | n];
  if (n < 0x100) return [(major << 5) | 24, n];
  if (n < 0x10000) return [(major << 5) | 25, n >> 8, n & 0xff];
  return [(major << 5) | 26, (n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
}

/** A COSE_Key map of small integer labels to integers or byte strings, in the order given. */
export function encodeCoseKey(entries) {
  const out = [...head(5, entries.length)];
  for (const [k, v] of entries) {
    for (const item of [k, v]) {
      if (item instanceof Uint8Array) out.push(...head(2, item.length), ...item);
      else if (Number.isInteger(item)) out.push(...(item < 0 ? head(1, -1 - item) : head(0, item)));
      else throw new TypeError("COSE key values are integers or bytes");
    }
  }
  return new Uint8Array(out);
}
