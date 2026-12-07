'use strict';

const logger = require('./logger');
const { buildFlowMods, flowContext, PRIORITY } = require('./flowPolicy');

const RYU_REST_URL = process.env.RYU_REST_URL || 'http://localhost:8080';
const DPID = Number(process.env.OF_DPID || '1');
const EXACT_COOKIE_MASK = '0xffffffffffffffff';

async function ryuRequest(path, flow) {
  const response = await fetch(new URL(path, RYU_REST_URL), {
    ...(flow && {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(flow),
    }),
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) throw new Error('Ryu returned HTTP ' + response.status + ' for ' + path);
  return response.text();
}

function deleteRule(context, cookie) {
  return {
    dpid: context.dpid,
    table_id: context.table_id,
    cookie,
    cookie_mask: EXACT_COOKIE_MASK,
    match: context.match,
    out_port: 0xffffffff,
    out_group: 0xffffffff,
  };
}

function legacyCookie(mac) {
  let hash = 0;
  for (const byte of mac.split(':')) hash = ((hash << 5) - hash + Number.parseInt(byte, 16)) | 0;
  return Math.abs(hash);
}

async function applyFlowMod(device, action = 'ADD') {
  try {
    const context = flowContext(device, DPID);
    const add = (rule) => ryuRequest('/stats/flowentry/add', rule);
    const remove = (cookie) => ryuRequest('/stats/flowentry/delete', deleteRule(context, cookie));
    const rules = action === 'DELETE' ? [] : buildFlowMods(device, DPID);
    // Stop traffic during replacement. If any request fails, the guard stays
    // ahead of partial rules until reconciliation can finish the replacement.
    await add({ ...deleteRule(context, context.guardCookie), priority: PRIORITY.guard, actions: [] });
    await remove(context.cookie);
    await remove(legacyCookie(context.match.eth_src));
    for (const rule of rules) await add(rule);
    await remove(context.guardCookie);
    return 'submitted';
  } catch (error) {
    logger.warn('OpenFlow policy submission failed', {
      device_id: device.device_id, segment_id: device.segment_id, error: error.message,
    });
    return 'failed';
  }
}

async function getSubmittedFlows() {
  const stats = JSON.parse(await ryuRequest('/stats/flow/' + DPID));
  if (!Array.isArray(stats[DPID])) throw new Error('Ryu did not return switch flow statistics');
  return stats[DPID];
}

function hasSubmittedPolicy(device, flows) {
  const { cookie, guardCookie } = flowContext(device, DPID);
  if (flows.some((flow) => Number(flow.cookie) === guardCookie)) return false;
  const expected = buildFlowMods(device, DPID);
  return flows.filter((flow) => Number(flow.cookie) === cookie).length === expected.length;
}

module.exports = { applyFlowMod, getSubmittedFlows, hasSubmittedPolicy };
