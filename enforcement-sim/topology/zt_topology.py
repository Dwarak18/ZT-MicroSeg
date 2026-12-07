#!/usr/bin/env python3
"""Isolated single-switch topology using the policy catalog's address ranges."""

from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.topo import Topo


class ZTTopology(Topo):
    def build(self):
        switch = self.addSwitch(
            's1', dpid='0000000000000001', protocols='OpenFlow13', failMode='secure',
        )
        # The /8 keeps the synthetic destinations on-link without a router.
        hosts = (
            ('hiot1', '10.10.20.10', '00:00:00:00:01:10'),
            ('hiot2', '10.10.20.11', '00:00:00:00:01:11'),
            ('hlaptop1', '10.10.30.10', '00:00:00:00:02:10'),
            ('hlaptop2', '10.10.30.11', '00:00:00:00:02:11'),
            ('hserver1', '10.10.40.10', '00:00:00:00:03:10'),
            ('hquar1', '10.0.0.50', '00:00:00:00:04:10'),
        )
        for port, (name, address, mac) in enumerate(hosts, start=1):
            host = self.addHost(name, ip=address + '/8', mac=mac)
            self.addLink(host, switch, port2=port)


def start_network():
    controller = RemoteController('c0', ip='127.0.0.1', port=6653)
    net = Mininet(
        topo=ZTTopology(), controller=controller, switch=OVSSwitch, autoStaticArp=True,
    )
    try:
        net.start()
        CLI(net)
    finally:
        net.stop()


if __name__ == '__main__':
    setLogLevel('info')
    start_network()
