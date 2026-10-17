'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { checkSegmentTransition } = require('../src/segmentDecision');
const { getDefaultSegment } = require('../src/segmentCatalog');

test('a camera anomaly restricts access without turning it into a sensor', () => {
  const device = { device_type: 'ip_camera', segment_id: 'iot_camera', trust_score: 0.55 };
  assert.deepEqual(checkSegmentTransition(device), {
    changed: false, oldSegment: 'iot_camera', newSegment: 'iot_camera',
  });
  device.trust_score = 0.34;
  assert.equal(checkSegmentTransition(device).newSegment, 'quarantine');
  device.segment_id = 'quarantine';
  device.trust_score = 0.40;
  assert.equal(checkSegmentTransition(device).newSegment, 'iot_camera');
});

test('blocked devices require a deliberate override to leave blocked', () => {
  assert.equal(checkSegmentTransition({
    device_type: 'windows_laptop', segment_id: 'blocked', trust_score: 0.9,
  }).newSegment, 'blocked');
});

test('classifier labels map to safe device classes', () => {
  assert.equal(getDefaultSegment('windows_laptop'), 'employee_laptop');
  assert.equal(getDefaultSegment('linux_server'), 'server');
  assert.equal(getDefaultSegment('android_phone'), 'quarantine');
});
