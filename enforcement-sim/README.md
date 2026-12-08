# OpenFlow enforcement lab

The lab applies the Node policy catalog to a dedicated OpenFlow 1.3 switch. Ryu installs a default drop and a discovery ARP rule. The policy engine adds source-MAC rules that require both an allowed IPv4 destination and an allowed TCP or UDP service port. Explicit subnet denials take priority. Unmatched traffic drops. Quarantine permits only the catalog's restricted services and destinations, including the lab remediation host. Blocked devices also lose ARP.

The topology uses one switch with DPID 1 and synthetic on-link addresses. It has no routed internet, IPv6 allowances, or connection tracking. A forward trace demonstrates the switch's decision for one direction. It does not establish a full TCP session or demonstrate cryptographic device identity.

## Start the isolated Linux lab

Install Mininet and Open vSwitch on an isolated Linux VM or host. From this directory, create a Python 3.11 virtual environment for Ryu.

~~~bash
sudo apt-get install mininet openvswitch-switch
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install setuptools==67.6.1 wheel
python -m pip install --no-build-isolation -r requirements.txt
python run_controller.py controller/zt_controller.py ryu.app.ofctl_rest \
  --wsapi-port 8080 --ofp-tcp-listen-port 6653
~~~

In a separate terminal on the switch host, launch Mininet. Keep the topology open during the checks.

~~~bash
sudo python3 topology/zt_topology.py
~~~

Start the core services using the [setup guide](../docs/setup.md). Set `RYU_REST_URL` to the controller address reachable from the policy container and keep the controller restricted to the lab. The default datapath ID is 1. Verify that Ryu reports DPID 1 at `/stats/switches`. [Ryu REST reference](https://ryu.readthedocs.io/en/latest/app/ofctl_rest.html)

## Verify traffic decisions

Run these requests against the local policy API. If this MAC already exists in a reused lab database, begin with an override to `employee_laptop` and trust score `0.70` in place of the first registration.

~~~bash
api=http://localhost:8000/devices
mac=00:00:00:00:02:10

curl -fsS "$api/classify" -H 'Content-Type: application/json' \
  -d '{"device_id":"00:00:00:00:02:10","ip_address":"10.10.30.10","device_type":"windows_laptop","classification_confidence":0.97}'
sudo bash scripts/test_isolation.sh laptop

curl -fsS "$api/$mac/override" -H 'Content-Type: application/json' \
  -d '{"segment_id":"quarantine","trust_score":0.4,"justification":"Lab quarantine check"}'
sudo bash scripts/test_isolation.sh quarantine

curl -fsS "$api/$mac/override" -H 'Content-Type: application/json' \
  -d '{"segment_id":"blocked","trust_score":0.1,"justification":"Lab blocked state check"}'
sudo bash scripts/test_isolation.sh blocked
~~~

The API and dashboard report `pending`, `submitted`, or `failed` for enforcement. Submission and switch traffic evidence are separate. Rule replacement guards the source while new rules are installed. If a request fails after the switch accepts the guard, the guard stays in place until retry. If the switch cannot be reached, traffic may continue under its last installed rules. The policy service checks switch flow inventory about every 15 seconds and reapplies missing or incomplete rule sets, including after a controller reconnect. This inventory check uses policy cookies and rule counts.

For a reconnect check, disconnect the controller in the lab and wait for `failed` in the device state endpoint. Reconnect it and wait for `submitted`, then rerun the trace for the current segment.

## Verified switch behavior

On December 7, 2026, a Linux container ran Ryu 4.34 and Open vSwitch with synthetic ports. Traces showed HTTPS to the server forwarding in the laptop segment and dropping in quarantine. Unlisted ports, unlisted DNS destinations, and HTTPS to the denied camera subnet dropped. Quarantine HTTPS to remediation forwarded, and blocking dropped remediation traffic and source ARP. Injected TCP frames and destination-port counters confirmed the HTTPS and unlisted-port outcomes. Disconnecting Ryu changed the policy API status to `failed`. Reconnecting restored the quarantine rules and changed the status to `submitted`.

The checks used Open vSwitch's dummy datapath. The Mininet host-namespace topology, bidirectional sessions, and physical switch behavior still need separate verification.
