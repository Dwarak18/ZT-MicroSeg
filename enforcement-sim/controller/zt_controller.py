"""
ZT-MicroSeg Ryu OpenFlow 1.3 Controller App
Manages network switches, installs default-deny policies, allows ARP,
and supports dynamic flow modification via Ryu's REST API.
"""

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet
from ryu.lib.packet import ethernet
from ryu.lib.packet import ether_types
from ryu.lib.packet import arp
import logging

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class ZTMicroSegController(app_manager.RyuApp):
    """
    Ryu controller managing OpenFlow switches to enforce dynamic micro-segmentation.
    Co-exists with ryu.app.ofctl_rest to handle flow-mods from the policy-engine.
    """
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(ZTMicroSegController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        logger.info("ZT-MicroSeg Controller initialized. OF Version: 1.3")

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """Called during switch handshake. Installs table-miss and baseline rules."""
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        logger.info(f"Switch joined: DPID={datapath.id}")

        # Clear existing flow rules to ensure fresh state
        self.clear_flows(datapath)

        # Rule 1: Table-miss flow entry (Default Deny/Drop)
        # Match all packets, Action: empty (DROP), Priority: 0
        match_all = parser.OFPMatch()
        actions_drop = []
        self.add_flow(datapath, 0, match_all, actions_drop, 
                      cookie=0, description="Default Deny Table-Miss")

        # Rule 2: Allow ARP packets everywhere (Priority 10)
        # ARP is required for network health and neighbor discovery
        match_arp = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_ARP)
        actions_arp = [parser.OFPActionOutput(ofproto.OFPP_NORMAL)]
        self.add_flow(datapath, 10, match_arp, actions_arp, 
                      cookie=1, description="Allow ARP Baseline")

        # Rule 3: Send unknown packets (non-ARP IPv4) to controller for inspection
        # This lets the controller see new devices joining the network
        match_ipv4 = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP)
        actions_controller = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                                      ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 5, match_ipv4, actions_controller,
                      cookie=2, description="Redirect IPv4 Miss to Controller")

    def add_flow(self, datapath, priority, match, actions, buffer_id=None, cookie=0, description=""):
        """Utility helper to install a flow rule on a switch."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        
        if buffer_id:
            mod = parser.OFPFlowMod(
                datapath=datapath, buffer_id=buffer_id, cookie=cookie,
                priority=priority, match=match, instructions=inst
            )
        else:
            mod = parser.OFPFlowMod(
                datapath=datapath, cookie=cookie,
                priority=priority, match=match, instructions=inst
            )
        
        datapath.send_msg(mod)
        logger.info(f"Installed flow on DPID={datapath.id} | Priority={priority} | Cookie={cookie} | {description}")

    def clear_flows(self, datapath):
        """Clears all flows from the datapath's flow tables."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        empty_match = parser.OFPMatch()
        instructions = []
        mod = parser.OFPFlowMod(
            datapath=datapath, 
            cookie=0, 
            cookie_mask=0, 
            table_id=ofproto.OFPTT_ALL,
            command=ofproto.OFPFC_DELETE, 
            out_port=ofproto.OFPP_ANY,
            out_group=ofproto.OFPG_ANY, 
            match=empty_match, 
            instructions=instructions
        )
        datapath.send_msg(mod)
        logger.info(f"Cleared all flows on DPID={datapath.id}")

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        """Handles packets diverted to the controller."""
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        # Ignore LLDP/IPv6 multicast etc.
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        if eth.dst.startswith('33:33'):
            return

        dst = eth.dst
        src = eth.src
        dpid = datapath.id

        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        logger.debug(f"PacketIn: DPID={dpid} | Src={src} -> Dst={dst} | InPort={in_port}")

        # Basic MAC learning logic
        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # If we learned the destination, we can forward the packet
        # Note: We do NOT install a permanent forwarding flow here to prevent bypassing
        # our Zero-Trust policies. Dynamic whitelist rules are instead pushed by the
        # policy-engine via ofctl_rest.
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(
            datapath=datapath, buffer_id=msg.buffer_id,
            in_port=in_port, actions=actions, data=data
        )
        datapath.send_msg(out)
