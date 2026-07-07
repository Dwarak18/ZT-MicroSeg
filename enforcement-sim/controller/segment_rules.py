"""
Segment Isolation Rule Generator for ZT-MicroSeg
Translates policy-engine decisions into OpenFlow match-action definitions.
"""

# Protocol to port mappings
PROTOCOL_PORT_MAP = {
    'RTSP': 554,
    'MQTT': 1883,
    'HTTP': 80,
    'HTTPS': 443,
    'SSH': 22,
    'DNS': 53,
    'COAP': 5683,
    'SMTP': 25,
    'IMAP': 143
}

# Protocol to IP Protocol numbers
IP_PROTO_MAP = {
    'TCP': 6,
    'UDP': 17
}

# Maps protocols to their default transport layer
PROTOCOL_TRANSPORT_MAP = {
    'RTSP': 'TCP',
    'MQTT': 'TCP',
    'HTTP': 'TCP',
    'HTTPS': 'TCP',
    'SSH': 'TCP',
    'DNS': 'UDP',
    'COAP': 'UDP',
    'SMTP': 'TCP',
    'IMAP': 'TCP'
}

def generate_allow_rules(src_mac, allowed_dst_ips, allowed_protocols):
    """
    Generates a list of rules that permit specific traffic.
    Everything else falls through to default deny/drop.
    """
    rules = []
    
    # 1. Allow ARP for network discovery and resolution
    rules.append({
        'match': {
            'eth_src': src_mac,
            'eth_type': 0x0806 # ARP
        },
        'actions': [{'type': 'OUTPUT', 'port': 'NORMAL'}],
        'priority': 200
    })
    
    # 2. Allow DNS (UDP port 53) to any allowed IP if DNS is in allowed_protocols
    if 'DNS' in allowed_protocols:
        rules.append({
            'match': {
                'eth_src': src_mac,
                'eth_type': 0x0800, # IPv4
                'ip_proto': IP_PROTO_MAP['UDP'],
                'udp_dst': PROTOCOL_PORT_MAP['DNS']
            },
            'actions': [{'type': 'OUTPUT', 'port': 'NORMAL'}],
            'priority': 150
        })

    # 3. Handle protocol and destination whitelisting
    for dst_ip in allowed_dst_ips:
        # Check if destination is wildcard/internet or specific subnet
        ip_match = {}
        if dst_ip != "0.0.0.0/0":
            ip_match['ipv4_dst'] = dst_ip

        for proto in allowed_protocols:
            if proto == 'DNS':
                continue # Handled above
            
            transport = PROTOCOL_TRANSPORT_MAP.get(proto, 'TCP')
            port = PROTOCOL_PORT_MAP.get(proto)
            
            if port is None:
                # No specific port, allow all transport traffic to this destination
                rules.append({
                    'match': {
                        'eth_src': src_mac,
                        'eth_type': 0x0800,
                        'ip_proto': IP_PROTO_MAP[transport],
                        **ip_match
                    },
                    'actions': [{'type': 'OUTPUT', 'port': 'NORMAL'}],
                    'priority': 100
                })
            else:
                # Port-specific whitelist
                port_match = {'tcp_dst' if transport == 'TCP' else 'udp_dst': port}
                rules.append({
                    'match': {
                        'eth_src': src_mac,
                        'eth_type': 0x0800,
                        'ip_proto': IP_PROTO_MAP[transport],
                        **ip_match,
                        **port_match
                    },
                    'actions': [{'type': 'OUTPUT', 'port': 'NORMAL'}],
                    'priority': 120
                })

    return rules

def generate_deny_rule(src_mac):
    """
    Explicitly drops all traffic from a source MAC.
    """
    return {
        'match': {
            'eth_src': src_mac
        },
        'actions': [], # Empty actions list means DROP
        'priority': 90
    }

def generate_quarantine_rules(src_mac):
    """
    Generates quarantine segment rules:
    - Allow DNS (UDP port 53) to external DNS (e.g. 8.8.8.8)
    - Allow HTTP/HTTPS to the internet
    - Drop all other traffic (handled by default drop, but we add an explicit drop)
    """
    rules = []
    
    # Allow ARP
    rules.append({
        'match': {
            'eth_src': src_mac,
            'eth_type': 0x0806
        },
        'actions': [{'type': 'OUTPUT', 'port': 'NORMAL'}],
        'priority': 200
    })
    
    # Allow DNS to 8.8.8.8
    rules.append({
        'match': {
            'eth_src': src_mac,
            'eth_type': 0x0800,
            'ip_proto': IP_PROTO_MAP['UDP'],
            'ipv4_dst': '8.8.8.8',
            'udp_dst': PROTOCOL_PORT_MAP['DNS']
        },
        'actions': [{'type': 'OUTPUT', 'port': 'NORMAL'}],
        'priority': 150
    })
    
    # Allow HTTP (port 80) to internet
    rules.append({
        'match': {
            'eth_src': src_mac,
            'eth_type': 0x0800,
            'ip_proto': IP_PROTO_MAP['TCP'],
            'tcp_dst': PROTOCOL_PORT_MAP['HTTP']
        },
        'actions': [{'type': 'OUTPUT', 'port': 'NORMAL'}],
        'priority': 120
    })
    
    # Allow HTTPS (port 443) to internet
    rules.append({
        'match': {
            'eth_src': src_mac,
            'eth_type': 0x0800,
            'ip_proto': IP_PROTO_MAP['TCP'],
            'tcp_dst': PROTOCOL_PORT_MAP['HTTPS']
        },
        'actions': [{'type': 'OUTPUT', 'port': 'NORMAL'}],
        'priority': 120
    })
    
    # Drop all internal traffic (10.0.0.0/8)
    rules.append({
        'match': {
            'eth_src': src_mac,
            'eth_type': 0x0800,
            'ipv4_dst': '10.0.0.0/8'
        },
        'actions': [], # DROP
        'priority': 100
    })
    
    return rules
