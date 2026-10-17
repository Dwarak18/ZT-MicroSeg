'use strict';

const { getDefaultSegment, getSegmentPolicy } = require('./segmentCatalog');

/** Keep a device in its class policy until its trust falls below that class's floor. */
function checkSegmentTransition(device) {
  const classSegment = getDefaultSegment(device.device_type);
  const classFloor = getSegmentPolicy(classSegment).score_floor;
  const newSegment = device.segment_id === 'blocked' || device.trust_score < 0.20
    ? 'blocked'
    : classSegment === 'quarantine' || device.trust_score < classFloor
      ? 'quarantine'
      : classSegment;
  return {
    changed: newSegment !== device.segment_id,
    oldSegment: device.segment_id,
    newSegment,
  };
}

module.exports = { checkSegmentTransition };
