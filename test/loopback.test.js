'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

// Safety regression guard: the vulnerable track must never become reachable
// from the LAN or the internet. The entry point binds loopback explicitly,
// and nothing in the server may bind all interfaces.
test('server entry point binds loopback only', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
  assert.match(source, /server\.listen\(port, '127\.0\.0\.1'/);
  assert.doesNotMatch(source, /0\.0\.0\.0/);
});
