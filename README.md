# net-guard

Tells you whether an IP address is on the public internet. One list to use wherever your server fetches an address that someone else chose, which is the usual setup for SSRF attacks.

No dependencies. Node 20 or newer.

## Install

```sh
npm install github:krtuworks/net-guard
```

```js
const { isPublicAddress } = require('@krtuworks/net-guard');

isPublicAddress('8.8.8.8');                 // true
isPublicAddress('10.0.0.1');                // false
isPublicAddress('169.254.169.254');         // false (cloud metadata)
isPublicAddress('::ffff:127.0.0.1');        // false (IPv4 loopback inside IPv6)
isPublicAddress('2001:4860:4860::8888');    // true
isPublicAddress('localhost');               // false (not an address literal)
```

Or copy `index.cjs` into your project. Type definitions are in `index.d.cts`.

## What counts as not public

**IPv4:** this network (`0/8`), `10/8`, loopback `127/8`, CGNAT `100.64/10`, link-local `169.254/16` (cloud metadata lives at `169.254.169.254`), `172.16/12`, IETF protocol assignments `192.0.0/24`, the three documentation ranges, `192.168/16`, benchmarking `198.18/15`, multicast, reserved space and broadcast.

**IPv6:** `::` and `::1`, unique-local `fc00::/7`, link-local `fe80::/10`, deprecated site-local `fec0::/10`, multicast, documentation `2001:db8::/32`, discard `100::/64`, and the Teredo and 6to4 tunnels, because both carry an IPv4 address inside. Every IPv4 address carried in an IPv6 one (mapped `::ffff:0:0/96` in dotted or hex form, compatible `::/96`, NAT64 `64:ff9b::/96`) is judged by the IPv4 rules.

**Anything that is not a valid address literal** returns `false`: names, empty strings, malformed input, values that are not strings. It fails closed.

## Using it for a server-side fetch

The function only judges an address. Two checks around it are yours to make: a host name must be resolved first, and every address it resolves to must pass, at the moment the connection is made. If you check a name once and connect later, an attacker can answer the first lookup with a public address and the second with an internal one.

```js
const dns = require('node:dns');
const http = require('node:http');
const { isIP } = require('node:net');
const { isPublicAddress } = require('@krtuworks/net-guard');

// Runs at connect time, so the address that is checked is the address that is used.
function lookup(host, options, callback) {
  dns.lookup(host, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err);
    if (!addresses.every((a) => isPublicAddress(a.address))) {
      return callback(new Error(`${host} resolves to a non-public address`));
    }
    if (options.all) return callback(null, addresses);
    callback(null, addresses[0].address, addresses[0].family);
  });
}

function fetchPublic(rawUrl) {
  const url = new URL(rawUrl);
  // Node never calls `lookup` for an IP literal, so check those yourself.
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (isIP(host) && !isPublicAddress(host)) return Promise.reject(new Error(`${host} is not public`));
  return new Promise((resolve, reject) => http.get(url, { lookup }, resolve).on('error', reject));
}
```

If you follow redirects, run the same checks on every hop.

## Not included

Host name rules (`localhost`, `.internal` and the like) and the DNS step are not part of this package. They differ between projects, so they stay with the caller.

## Tests

```sh
npm test
```

## License

MIT. See [LICENSE](LICENSE).
