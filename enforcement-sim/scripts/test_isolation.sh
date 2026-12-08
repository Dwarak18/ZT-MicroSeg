#!/usr/bin/env bash
# Trace synthetic traffic on the dedicated Mininet lab switch.
set -eo pipefail

source_mac=00:00:00:00:02:10

trace() {
    local destination_mac=$1 fields=$2 expected=$3 label=$4
    local result
    result=$(ovs-appctl ofproto/trace s1 "in_port=3,dl_src=$source_mac,dl_dst=$destination_mac,$fields")
    if [[ $expected == drop ]]; then
        if ! grep -q '^Datapath actions: drop$' <<<"$result"; then
            printf 'Expected drop for %s\n%s\n' "$label" "$result" >&2
            exit 1
        fi
    elif ! grep -Eq '^Datapath actions: [0-9,]+$' <<<"$result"; then
        printf 'Expected an output port for %s\n%s\n' "$label" "$result" >&2
        exit 1
    fi
    printf '%s: %s\n' "$label" "$expected"
}

case "$1" in
    laptop)
        trace 00:00:00:00:03:10 'tcp,nw_dst=10.10.40.10,tcp_dst=443' forward 'HTTPS to server'
        trace 00:00:00:00:03:10 'udp,nw_dst=10.10.40.10,udp_dst=9999' drop 'Unlisted UDP service'
        trace 00:00:00:00:01:10 'tcp,nw_dst=10.10.20.10,tcp_dst=443' drop 'Denied camera subnet'
        ;;
    quarantine)
        trace 00:00:00:00:03:10 'tcp,nw_dst=10.10.40.10,tcp_dst=443' drop 'Former server access'
        trace 00:00:00:00:04:10 'tcp,nw_dst=10.0.0.50,tcp_dst=443' forward 'HTTPS to remediation host'
        ;;
    blocked)
        trace 00:00:00:00:04:10 'tcp,nw_dst=10.0.0.50,tcp_dst=443' drop 'HTTPS after block'
        trace 00:00:00:00:04:10 'arp' drop 'ARP after block'
        ;;
    *)
        printf 'Usage: %s {laptop|quarantine|blocked}\n' "$0" >&2
        exit 2
        ;;
esac\n