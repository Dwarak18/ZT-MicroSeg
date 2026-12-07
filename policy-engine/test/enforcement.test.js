'use strict';

const assert = require('node:assert/strict');
const http = require('node:http');
const test = require('node:test');
const { buildFlowMods, PRIORITY } = require('../src/flowPolicy');

const device = { device_id: '02:00:00:00:00:01', segment_id: 'employee_laptop' };

test('policy rules combine destination and service and default to dropping unmatched traffic', () => {
  const rules = buildFlowMods(device);
  assert.ok(rules.some(({ match, actions }) =>
    match.ipv4_dst === '10.10.40.0/24' && match.tcp_dst === 443 && actions.length === 1));
  assert.equal(rules.some(({ match, actions }) =>
    match.ip_proto && actions.length && !match.ipv4_dst), false);
  assert.ok(rules.some(({ match, priority, actions }) =>
    match.ipv4_dst === '10.10.20.0/24' && priority === PRIORITY.deny && actions.length === 0));
  assert.ok(rules.some(({ match, priority, actions }) =>
    Object.keys(match).length === 1 && priority === PRIORITY.fallback && actions.length === 0));

  const quarantine = buildFlowMods({ ...device, segment_id: 'quarantine' });
  assert.ok(quarantine.some(({ match }) => match.ipv4_dst === '10.0.0.50/32' && match.tcp_dst === 443));
  assert.equal(quarantine.some(({ match, actions }) =>
    match.ipv4_dst === '10.10.40.0/24' && actions.length), false);

  const blocked = buildFlowMods({ ...device, segment_id: 'blocked' });
  assert.equal(blocked.length, 1);
  assert.deepEqual(blocked[0].actions, []);
});

test('replacement holds a guard through partial failure and releases it after a successful retry', async () => {
  const requests = [];
  let failRule = true;
  const server = http.createServer((req, res) => {
    let data = '';
    req.on('data', (chunk) => { data += chunk; });
    req.on('end', () => {
      const body = JSON.parse(data);
      requests.push({ path: req.url, body });
      res.writeHead(failRule && body.priority === PRIORITY.fallback ? 503 : 200);
      res.end('{}');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const previousUrl = process.env.RYU_REST_URL;
  process.env.RYU_REST_URL = 'http://127.0.0.1:' + server.address().port;

  try {
    const { applyFlowMod, hasSubmittedPolicy } = require('../src/enforcement');
    assert.equal(await applyFlowMod(device, 'MODIFY'), 'failed');
    const guard = requests[0].body;
    assert.equal(guard.priority, PRIORITY.guard);
    assert.deepEqual(guard.actions, []);
    assert.equal(requests.some(({ path, body }) => path.endsWith('/delete') && body.cookie === guard.cookie), false);

    failRule = false;
    requests.length = 0;
    assert.equal(await applyFlowMod(device, 'MODIFY'), 'submitted');
    assert.equal(requests.at(-1).path, '/stats/flowentry/delete');
    assert.equal(requests.at(-1).body.cookie, guard.cookie);
    assert.ok(requests.filter(({ path }) => path.endsWith('/delete'))
      .every(({ body }) => body.match.eth_src === device.device_id));

    const requestedRules = buildFlowMods(device);
    assert.equal(hasSubmittedPolicy(device, requestedRules), true);
    assert.equal(hasSubmittedPolicy(device, requestedRules.slice(1)), false);
    assert.equal(hasSubmittedPolicy(device, [...requestedRules, guard]), false);
  } finally {
    if (previousUrl === undefined) delete process.env.RYU_REST_URL;
    else process.env.RYU_REST_URL = previousUrl;
    await new Promise((resolve) => server.close(resolve));
  }
});
