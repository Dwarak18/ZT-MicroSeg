# 🚀 Enforcement Simulation — ZT-MicroSeg

This component simulates the network infrastructure and Software-Defined Networking (SDN) control plane to enforce the micro-segmentation decisions made by the `policy-engine`.

---

## 🛠️ Stack

- **Python 3.11+**
- **Mininet** (Network simulation engine)
- **Open vSwitch (OVS)** (Virtual switch supporting OpenFlow 1.3)
- **Ryu Controller** (Python-based OpenFlow SDN controller framework)
- **Ryu ofctl_rest** (Standard REST API app mapping JSON requests to OpenFlow instructions)

---

## 📐 Simulated Topology

The topology is defined in `topology/zt_topology.py` and creates two virtual switches:

1. **Core Switch (`s1`)**: Connects primary device classes (IoT segment, Laptops, Servers).
2. **Quarantine Switch (`s2`)**: Isolated switch reserved for infected/malicious hosts.

A network bridge connects `s1` and `s2` over physical/virtual interfaces.

---

## 🚀 Running the Simulation

> ⚠️ **Platform Note**: Mininet requires a Linux environment (Linux VM, WSL2 with systemd, or bare metal). It cannot run natively on Windows or macOS.

### Step 1: Install Dependencies (Linux/WSL2)

Install Mininet and Open vSwitch:
```bash
sudo apt-get update
sudo apt-get install -y mininet openvswitch-switch openvswitch-testcontroller
sudo systemctl start openvswitch-switch
```

Install Ryu controller and Python requirements:
```bash
pip install -r requirements.txt
```

### Step 2: Start the Ryu Controller
Start the Ryu controller with the `zt_controller` and standard `ofctl_rest` app loaded:
```bash
ryu-manager controller/zt_controller.py ryu.app.ofctl_rest --wsapi-port 8080 --ofp-tcp-listen-port 6653
```
- **Port 6653**: OpenFlow switch listener
- **Port 8080**: Northbound REST API for flow modifications (used by the `policy-engine`)

### Step 3: Launch Mininet Topology
In a separate terminal, launch the simulated network topology:
```bash
sudo python topology/zt_topology.py
```
This starts the hosts, links them to the switches, connects switches to the Ryu controller, and opens the Mininet interactive CLI (`mininet>`).

---

## 🧪 Testing Isolation

With the topology running, execute the helper script to view the switch flow tables:
```bash
sudo bash scripts/test_isolation.sh
```

### Flow Rule Lifecycle:
1. **Switch Handshake**: `zt_controller` clears all tables, sets table-miss to DROP (default deny), and whitelists ARP.
2. **New Device Classification**: Policy engine receives device classification, calls `POST /stats/flowentry/add` to Ryu.
3. **SDN Update**: Ryu pushes the whitelist flow entries to the switch.
4. **Behavior Anomaly**: Fingerprint agent flags anomaly → policy engine downgrades device → sends `DELETE` flow-mod to remove old whitelist rules → sends `ADD` to quarantine the MAC.
