import test from 'node:test';
import assert from 'node:assert/strict';
import { parseAddress, parsePrefix, classify, subnet } from '../src/lib/ipv4.ts';

test('strict dotted decimal and prefix validation', () => {
  for (const bad of ['', ' ', '1.2.3', '1.2.3.4.5', '10.0.0.256', '01.2.3.4', '10..2.3', '1.1.-1.4', '1.2.3.4/24', '1.1.1.2e1', '::1']) {
    assert.equal(parseAddress(bad), null, bad);
  }
  for (const bad of ['', ' ', '/', '//1', '33', '-1', '3.2', '1e1', '0x10', '24abc', '/ 1']) {
    assert.equal(parsePrefix(bad), null, bad);
  }
  assert.equal(parseAddress('255.255.255.255'), 4294967295);
  assert.equal(parseAddress('0.0.0.0'), 0);
  for (let prefix = 0; prefix <= 32; prefix++) {
    assert.equal(parsePrefix('/' + prefix), prefix);
    assert.equal(parsePrefix(String(prefix)), prefix);
  }
});

test('all 33 prefixes agree with a BigInt bit mask, including unsigned boundaries', () => {
  const full = 0xffffffffn;
  const dot = n => [24n, 16n, 8n, 0n].map(b => (n >> b) & 255n).join('.');
  for (let p = 0; p <= 32; p++) {
    const wild = full >> BigInt(p);
    for (const ip of [0n, 1n, 0x7fffffffn, 0x80000000n, 0xc0a80119n, 0xcb00718en, full - 1n, full]) {
      const first = ip & (full ^ wild);
      const last = ip | wild;
      const result = subnet(Number(ip), p);
      assert.equal(result.address, dot(ip));
      assert.equal(result.binary, ip.toString(2).padStart(32, '0'));
      assert.equal(result.network, dot(first));
      assert.equal(result.end, dot(last));
      assert.equal(result.total, Number(wild + 1n));
      assert.equal(result.mask, dot(full ^ wild));
      assert.equal(result.wildcard, dot(wild));
      assert.equal(result.broadcast, p && p < 31 ? dot(last) : null);
      const skip = p < 31 ? 1n : 0n;
      assert.equal(result.first, p ? dot(first + skip) : null);
      assert.equal(result.last, p ? dot(last - skip) : null);
      assert.equal(result.hosts, p ? Number(last - first + 1n - 2n * skip) : null);
    }
  }
});

test('address use is independent of the selected prefix', () => {
  const cases = {
    '0.0.0.0': 'Unspecified', '0.0.0.1': 'This network', '10.0.0.1': 'Private',
    '100.63.255.255': 'Public', '100.64.0.0': 'Shared', '100.127.255.255': 'Shared',
    '100.128.0.0': 'Public', '127.1.2.3': 'Loopback', '169.254.1.1': 'Link-local',
    '172.15.255.255': 'Public', '172.16.0.0': 'Private', '172.31.255.255': 'Private',
    '172.32.0.0': 'Public', '192.0.0.9': 'anycast', '192.0.0.171': 'NAT64',
    '192.0.0.172': 'IETF', '192.168.1.25': 'Private', '192.0.2.1': 'Documentation',
    '198.19.255.255': 'Benchmarking', '198.51.100.1': 'Documentation',
    '203.0.113.1': 'Documentation', '224.0.0.0': 'Multicast', '239.255.255.255': 'Multicast',
    '240.0.0.0': 'Reserved', '255.255.255.255': 'Limited broadcast',
  };
  for (const [address, use] of Object.entries(cases)) assert.ok(classify(parseAddress(address)).includes(use), address);
});
