#!/usr/bin/env python3
"""
ZT-MicroSeg Mininet Topology Configuration
Simulates a multi-switch SDN topology for Zero Trust micro-segmentation enforcement.
"""

from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info

class ZTTopology(Topo):
    """
    Zero Trust Micro-Segmentation Network Topology.
    
    [h_iot1] ---\                                 /-- [h_quarantine1]
    [h_iot2] ----+-- [s1: Core Switch] --- [s2: Q Switch]
    [h_laptop1]-/            |
    [h_laptop2]              |
    [h_server1] -------------/
    """
    def build(self):
        # Add Switches
        s1 = self.addSwitch('s1', dpid='0000000000000001', protocols='OpenFlow13')
        s2 = self.addSwitch('s2', dpid='0000000000000002', protocols='OpenFlow13')
        
        # Link core switch and quarantine switch
        self.addLink(s1, s2, port1=10, port2=10)
        
        # Add Hosts
        # 1. IoT Segment
        h_iot1 = self.addHost('hiot1', ip='10.0.1.10/24', mac='00:00:00:00:01:10')
        h_iot2 = self.addHost('hiot2', ip='10.0.1.11/24', mac='00:00:00:00:01:11')
        self.addLink(h_iot1, s1, port1=1, port2=1)
        self.addLink(h_iot2, s1, port1=1, port2=2)
        
        # 2. Laptop Segment
        h_laptop1 = self.addHost('hlaptop1', ip='10.0.2.10/24', mac='00:00:00:00:02:10')
        h_laptop2 = self.addHost('hlaptop2', ip='10.0.2.11/24', mac='00:00:00:00:02:11')
        self.addLink(h_laptop1, s1, port1=1, port2=3)
        self.addLink(h_laptop2, s1, port1=1, port2=4)
        
        # 3. Server Segment
        h_server1 = self.addHost('hserver1', ip='10.0.3.10/24', mac='00:00:00:00:03:10')
        self.addLink(h_server1, s1, port1=1, port2=5)
        
        # 4. Quarantine Segment (attached to Switch 2)
        h_quarantine1 = self.addHost('hquar1', ip='10.0.4.10/24', mac='00:00:00:00:04:10')
        self.addLink(h_quarantine1, s2, port1=1, port2=1)

def start_network():
    """Starts the Mininet network and connects to the Ryu OpenFlow controller."""
    info('*** Creating network topology\n')
    topo = ZTTopology()
    
    info('*** Connecting to Ryu OpenFlow Controller\n')
    controller = RemoteController('c0', ip='127.0.0.1', port=6653)
    
    net = Mininet(
        topo=topo,
        controller=controller,
        switch=OVSSwitch,
        autoSetMacs=True,
        autoStaticArp=True
    )
    
    info('*** Starting Network\n')
    net.start()
    
    info('*** Running CLI\n')
    CLI(net)
    
    info('*** Stopping Network\n')
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    start_network()
