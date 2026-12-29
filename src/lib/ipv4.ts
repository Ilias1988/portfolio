// Work in exact, unsigned Number values, including the 2^32 addresses in /0.
const space = 2 ** 32;
const octet = /^(?:0|[1-9][0-9]{0,2})$/;

export function parseAddress(text: string) {
  const parts = text.trim().split('.');
  if (parts.length !== 4 || parts.some(p => !octet.test(p) || Number(p) > 255)) return null;
  return parts.reduce((value, part) => value * 256 + Number(part), 0);
}

export function parsePrefix(text: string) {
  const digits = text.trim().replace(/^\//, '');
  return octet.test(digits) && Number(digits) <= 32 ? Number(digits) : null;
}

function dotted(value: number) {
  return [24, 16, 8, 0].map(shift => (value >>> shift) & 255).join('.');
}

// IANA IPv4 Special-Purpose Address Registry, plus multicast (RFC 1112).
// More specific assignments take precedence over their enclosing block.
const ranges: [string, number, string][] = [
  ['0.0.0.0', 32, 'Unspecified address'],
  ['0.0.0.0', 8, 'This network'],
  ['10.0.0.0', 8, 'Private'],
  ['100.64.0.0', 10, 'Shared address space (carrier-grade NAT)'],
  ['127.0.0.0', 8, 'Loopback'],
  ['169.254.0.0', 16, 'Link-local'],
  ['172.16.0.0', 12, 'Private'],
  ['192.0.0.0', 29, 'IPv4 service continuity'],
  ['192.0.0.8', 32, 'IPv4 dummy address'],
  ['192.0.0.9', 32, 'Port Control Protocol anycast'],
  ['192.0.0.10', 32, 'TURN anycast'],
  ['192.0.0.170', 31, 'NAT64/DNS64 discovery'],
  ['192.0.0.0', 24, 'IETF protocol assignments'],
  ['192.0.2.0', 24, 'Documentation (TEST-NET-1)'],
  ['192.31.196.0', 24, 'AS112'],
  ['192.52.193.0', 24, 'Automatic Multicast Tunneling'],
  ['192.88.99.2', 32, '6a44 relay anycast'],
  ['192.88.99.0', 24, 'Deprecated 6to4 relay block'],
  ['192.168.0.0', 16, 'Private'],
  ['192.175.48.0', 24, 'Direct delegation AS112'],
  ['198.18.0.0', 15, 'Benchmarking'],
  ['198.51.100.0', 24, 'Documentation (TEST-NET-2)'],
  ['203.0.113.0', 24, 'Documentation (TEST-NET-3)'],
  ['224.0.0.0', 4, 'Multicast'],
  ['255.255.255.255', 32, 'Limited broadcast'],
  ['240.0.0.0', 4, 'Reserved'],
];

export function classify(ip: number) {
  for (const [base, prefix, use] of ranges) {
    const offset = ip - parseAddress(base)!;
    if (offset >= 0 && offset < 2 ** (32 - prefix)) {
      return use === 'Private' ? 'Private · RFC 1918' : 'Special · ' + use;
    }
  }
  return 'Public address space · routing unverified';
}

export function subnet(ip: number, prefix: number) {
  const total = 2 ** (32 - prefix);
  const network = ip - ip % total;
  const end = network + total - 1;
  const conventional = prefix > 0 && prefix <= 30;
  const offset = conventional ? 1 : 0;
  return {
    address: dotted(ip), prefix, total,
    mask: dotted(space - total), wildcard: dotted(total - 1),
    network: dotted(network), end: dotted(end),
    broadcast: conventional ? dotted(end) : null,
    first: prefix ? dotted(network + offset) : null,
    last: prefix ? dotted(end - offset) : null,
    hosts: prefix ? total - 2 * offset : null,
    classification: classify(ip),
    binary: ip.toString(2).padStart(32, '0'),
  };
}
