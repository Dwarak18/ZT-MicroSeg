#!/bin/bash
# ZT-MicroSeg - Script to test segment isolation and inspect OVS flows.

echo "===================================================================="
echo "🛡️ ZT-MicroSeg Segment Isolation Test Tool"
echo "===================================================================="
echo ""

# Check if running as root (required for OVS commands)
if [ "$EUID" -ne 0 ]; then
  echo "❌ Error: Please run this script as root (sudo)."
  exit 1
fi

echo "1. Checking Open vSwitch (OVS) Switch Status..."
if ! ovs-vsctl show > /dev/null 2>&1; then
  echo "❌ Error: Open vSwitch is not running. Is Mininet active?"
  exit 1
fi
echo "✅ Open vSwitch is active."
echo ""

echo "2. Dumping Flow Tables for Switch s1 (Core Switch)..."
echo "--------------------------------------------------------------------"
ovs-ofctl -O OpenFlow13 dump-flows s1
echo "--------------------------------------------------------------------"
echo ""

echo "3. Dumping Flow Tables for Switch s2 (Quarantine Switch)..."
echo "--------------------------------------------------------------------"
ovs-ofctl -O OpenFlow13 dump-flows s2
echo "--------------------------------------------------------------------"
echo ""

echo "===================================================================="
echo "💡 How to test isolation inside Mininet CLI:"
echo "===================================================================="
echo "Once the Mininet prompt is active, run the following commands:"
echo ""
echo "A. Intra-segment communication (Should succeed):"
echo "   mininet> hiot1 ping hiot2 -c 2"
echo "   mininet> hlaptop1 ping hlaptop2 -c 2"
echo ""
echo "B. Inter-segment communication (Should fail by default):"
echo "   mininet> hiot1 ping hlaptop1 -c 2"
echo "   mininet> hlaptop1 ping hserver1 -c 2"
echo ""
echo "C. Quarantine enforcement (Should only reach external IPs if simulated):"
echo "   mininet> hquar1 ping hiot1 -c 2  (Should fail)"
echo ""
echo "===================================================================="
