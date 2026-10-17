'use strict';

const assert = require('node:assert/strict');
const http = require('node:http');
const test = require('node:test');

test('quarantine removes the prior allow flow before installing a drop flow', async () => {
  const requests = [];
  const server = http.createServer((req, res) => {
    let data = '';
    req.on('data', (chunk) => { data += chunk; });
    req.on('end', () => {
      requests.push({ path: req.url, body: JSON.parse(data) });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

  const loggerPath = require.resolve('../src/logger');
  const previousLogger = require.cache[loggerPath];
  const previousUrl = process.env.RYU_REST_URL;
  require.cache[loggerPath] = {
    exports: { info() {}, debug() {}, warn() {}, error() {} },
  };
  process.env.RYU_REST_URL = `http://127.0.0.1:${server.address().port}`;

  try {
    const { applyFlowMod } = require('../src/enforcement');
    const device = { device_id: '02:00:00:00:00:01', segment_id: 'employee_laptop' };
    await applyFlowMod(device, 'ADD');
    device.segment_id = 'quarantine';
    await applyFlowMod(device, 'MODIFY');

    assert.deepEqual(requests.map((request) => request.path), [
      '/stats/flowentry/add', '/stats/flowentry/delete', '/stats/flowentry/add',
    ]);
    assert.deepEqual(requests[0].body.actions, [{ type: 'OUTPUT', port: 'NORMAL' }]);
    assert.deepEqual(requests[2].body.actions, []);
    assert.equal(requests[1].body.match.dl_src, device.device_id);
  } finally {
    if (previousLogger) require.cache[loggerPath] = previousLogger;
    else delete require.cache[loggerPath];
    if (previousUrl === undefined) delete process.env.RYU_REST_URL;
    else process.env.RYU_REST_URL = previousUrl;
    await new Promise((resolve) => server.close(resolve));
  }
});
