'use strict';

const { getSegmentPolicy } = require('./segmentCatalog');

const IPV4 = 0x0800;
const ARP = 0x0806;
const TCP = 6;
const UDP = 17;
const NORMAL = [{ type: 'OUTPUT', port: 'NORMAL' }];
const SERVICES = {
  HTTP: [[TCP, 80]],
  HTTPS: [[TCP, 443]],
  SSH: [[TCP, 22]],
  DNS: [[TCP, 53], [UDP, 53]],
  NTP: [[UDP, 123]],
  RTSP: [[TCP, 554]],
  MQTT: [[TCP, 1883]],
  CoAP: [[UDP, 5683]],
  SMB: [[TCP, 445]],
  RDP: [[TCP, 3389], [UDP, 3389]],
  PostgreSQL: [[TCP, 5432]],
  gRPC: [[TCP, 50051]],
};

const PRIORITY = { fallback: 100, allow: 200, deny: 300, guard: 400 };

function flowContext(device, dpid) {
  const mac = device.device_id.toLowerCase();
  // Six MAC bytes plus a policy tag fit exactly in a JavaScript Number.
  const id = Number.parseInt(mac.replaceAll(':', ''), 16);
  return {
    dpid,
    table_id: 0,
    cookie: 2 ** 48 + id,
    guardCookie: 2 ** 49 + id,
    match: { eth_src: mac },
  };
}

function buildFlowMods(device, dpid = 1) {
  const policy = getSegmentPolicy(device.segment_id);
  const { guardCookie, ...base } = flowContext(device, dpid);
  const flow = (priority, match, actions = []) => ({
    ...base, priority, idle_timeout: 0, hard_timeout: 0,
    match: { ...base.match, ...match },
    actions,
  });
  const rules = [flow(PRIORITY.fallback, {})];
  if (policy.id === 'blocked') return rules;

  rules.push(flow(PRIORITY.allow, { eth_type: ARP }, NORMAL));
  for (const destination of policy.denied_destinations) {
    // The catalog uses /0 as its default-deny marker. The source fallback
    // already applies it, leaving specific allowlist entries reachable.
    if (destination !== '0.0.0.0/0') {
      rules.push(flow(PRIORITY.deny, { eth_type: IPV4, ipv4_dst: destination }));
    }
  }

  for (const destination of policy.allowed_destinations) {
    for (const service of policy.allowed_protocols) {
      const transports = SERVICES[service];
      if (!transports) throw new Error('Unknown OpenFlow service mapping: ' + service);
      for (const [protocol, port] of transports) {
        rules.push(flow(PRIORITY.allow, {
          eth_type: IPV4,
          ipv4_dst: destination,
          ip_proto: protocol,
          [protocol === TCP ? 'tcp_dst' : 'udp_dst']: port,
        }, NORMAL));
      }
    }
  }
  return rules;
}

module.exports = { buildFlowMods, flowContext, PRIORITY };
