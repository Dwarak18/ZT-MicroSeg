"""OpenFlow 1.3 baseline for the isolated ZT-MicroSeg switch."""

import logging

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, set_ev_cls
from ryu.lib.packet import ether_types
from ryu.ofproto import ofproto_v1_3

logger = logging.getLogger(__name__)


class ZTMicroSegController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """Reset this dedicated lab switch and wait for policy reconciliation."""
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        datapath.send_msg(parser.OFPFlowMod(
            datapath=datapath,
            table_id=0,
            command=ofproto.OFPFC_DELETE,
            out_port=ofproto.OFPP_ANY,
            out_group=ofproto.OFPG_ANY,
        ))
        datapath.send_msg(parser.OFPFlowMod(
            datapath=datapath,
            priority=0,
            match=parser.OFPMatch(),
        ))
        datapath.send_msg(parser.OFPFlowMod(
            datapath=datapath,
            cookie=1,
            priority=10,
            match=parser.OFPMatch(eth_type=ether_types.ETH_TYPE_ARP),
            instructions=[parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS,
                [parser.OFPActionOutput(ofproto.OFPP_NORMAL)],
            )],
        ))
        logger.info("Installed lab baseline on DPID=%s", datapath.id)
