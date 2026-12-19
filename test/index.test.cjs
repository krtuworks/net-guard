'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { isPublicAddress } = require('../index.cjs');

test('IPv4 private, reserved, metadata and documentation ranges are not public, at their edges', () => {
  for (const ip of [
    '0.0.0.0', '0.255.255.255', '10.0.0.1', '127.0.0.1', '100.64.0.1', '100.127.255.255', '169.254.169.254',
    '172.16.0.1', '172.20.0.5', '172.31.255.255', '192.0.0.1', '192.0.2.5', '192.168.1.1', '198.18.0.1',
    '198.19.1.1', '198.51.100.7', '203.0.113.9', '224.0.0.1', '239.255.255.255', '240.0.0.1', '255.255.255.255',
  ]) {
    assert.equal(isPublicAddress(ip), false, ip);
  }
});

test('control: public IPv4 just outside each range passes', () => {
  for (const ip of [
    '8.8.8.8', '1.1.1.1', '9.9.9.9', '1.0.0.0', '9.255.255.255', '11.0.0.0', '100.63.255.255',
    '100.128.0.0', '169.253.0.1', '172.15.0.1', '172.32.0.1', '192.0.1.1', '192.0.3.1', '192.169.0.1',
    '198.17.255.255', '198.20.0.1', '198.51.101.1', '203.0.114.1', '223.255.255.1',
  ]) {
    assert.equal(isPublicAddress(ip), true, ip);
  }
});

test('IPv6 special ranges and IPv4 carried inside IPv6 are judged by the IPv4 rules', () => {
  for (const ip of [
    '::', '::1', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'fe80::1%eth0', 'febf::1', 'ff02::1', '2001:db8::1',
    '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:10.0.0.1', '::ffff:192.168.1.1', '::ffff:169.254.169.254',
    '::ffff:0.0.0.0', '::ffff:0:0', '::127.0.0.1', '::2', '64:ff9b::10.0.0.1', '64:ff9b::a00:1',
  ]) {
    assert.equal(isPublicAddress(ip), false, ip);
  }
});

test('tunnels and retired ranges are not public: Teredo, 6to4, site-local, discard', () => {
  for (const ip of ['2001::1', '2001:0:4136:e378::1', '2002:c0a8:101::1', '2002:808:808::1', 'fec0::1', 'feff::1', '100::1', '100::ffff:ffff:ffff:ffff']) {
    assert.equal(isPublicAddress(ip), false, ip);
  }
});

test('control: public IPv6 and public IPv4 inside IPv6 pass', () => {
  for (const ip of ['2606:4700:4700::1111', '2001:4860:4860::8888', '2620:fe::fe', '::ffff:8.8.8.8', '::ffff:808:808', '64:ff9b::8.8.8.8', 'fbff::1', '2001:1::1', '2003::1']) {
    assert.equal(isPublicAddress(ip), true, ip);
  }
});

test('anything that is not an address literal is not public (fail closed)', () => {
  for (const ip of ['not-an-ip', '', '999.1.1.1', '10.0.0', '1:2:3:4:5:6:7:8:9', 'example.com', undefined, null, 42]) {
    assert.equal(isPublicAddress(ip), false, String(ip));
  }
});
