'use strict';
/*
 * Which addresses count as the public internet: the one list behind every server-side fetch whose
 * target someone else chose.
 * Callers check every address a host resolves to at connect time, so a name cannot pass a check on a
 * public address and then connect to an internal one.
 *
 * Not public: loopback, RFC1918, CGNAT, link-local (cloud metadata 169.254.169.254), "this network",
 * IETF protocol assignments, benchmarking, documentation, multicast, reserved, broadcast; on IPv6 the
 * unspecified and loopback addresses, unique-local, link-local, deprecated site-local, multicast,
 * documentation, discard, the Teredo and 6to4 tunnels (they carry an IPv4 address), and every
 * IPv4 address carried inside IPv6 (mapped ::ffff:0:0/96 in dotted or hex form, compatible ::/96,
 * NAT64 64:ff9b::/96) judged by the IPv4 rules. Anything that is not a valid address literal is not
 * public (fail closed).
 *
 * No dependencies, so it can be copied into any image.
 */
const { isIP } = require('node:net');

function privateV4(ip) {
  const o = ip.split('.').map(Number);
  if (o.length !== 4 || o.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = o;
  if (a === 0) return true; // 0.0.0.0/8 this network
  if (a === 10) return true; // 10/8
  if (a === 127) return true; // loopback
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64/10 CGNAT shared
  if (a === 169 && b === 254) return true; // 169.254/16 link-local, cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113/24 TEST-NET-3
  return a >= 224; // 224/4 multicast, 240/4 reserved, 255.255.255.255 broadcast
}

/** Any IPv6 literal (`::` compression, zone id, embedded dotted IPv4) as 8 hextets; null if malformed. */
function hextets(ip) {
  let s = ip.toLowerCase().split('%')[0];
  if (s.includes('.')) {
    const at = s.lastIndexOf(':');
    const v4 = s.slice(at + 1).split('.').map(Number);
    if (at < 0 || v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    s = `${s.slice(0, at + 1)}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 ? (halves[1] ? halves[1].split(':') : []) : null;
  if (tail !== null && head.length + tail.length > 7) return null;
  const groups = tail === null ? head : [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
  if (groups.length !== 8) return null;
  const nums = groups.map((g) => (g === '' ? 0 : parseInt(g, 16)));
  return nums.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff) ? null : nums;
}

function privateV6(ip) {
  const h = hextets(ip);
  if (!h) return true;
  const v4 = () => `${h[6] >> 8}.${h[6] & 0xff}.${h[7] >> 8}.${h[7] & 0xff}`;
  const zeroHigh = h.slice(0, 5).every((x) => x === 0);
  if (zeroHigh && h[5] === 0 && h[6] === 0 && h[7] <= 1) return true; // :: and ::1
  if (zeroHigh && (h[5] === 0xffff || h[5] === 0)) return privateV4(v4()); // mapped + compatible
  if (h[0] === 0x64 && h[1] === 0xff9b) return privateV4(v4()); // 64:ff9b::/96 NAT64
  if (h[0] >= 0xfc00 && h[0] <= 0xfdff) return true; // fc00::/7 unique-local
  if (h[0] >= 0xfe80 && h[0] <= 0xfebf) return true; // fe80::/10 link-local
  if (h[0] >= 0xfec0 && h[0] <= 0xfeff) return true; // fec0::/10 deprecated site-local
  if (h[0] === 0x2001 && h[1] === 0) return true; // 2001::/32 Teredo (tunnels an IPv4 address)
  if (h[0] === 0x2002) return true; // 2002::/16 6to4 (tunnels an IPv4 address)
  if (h[0] === 0x100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true; // 100::/64 discard
  if (h[0] >= 0xff00) return true; // ff00::/8 multicast
  return h[0] === 0x2001 && h[1] === 0x0db8; // 2001:db8::/32 documentation
}

/** True only for a valid IPv4/IPv6 literal on the public internet. */
function isPublicAddress(ip) {
  if (typeof ip !== 'string') return false;
  const family = isIP(ip);
  if (family === 4) return !privateV4(ip);
  if (family === 6) return !privateV6(ip);
  return false;
}

module.exports = { isPublicAddress };
