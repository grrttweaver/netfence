# Sourced by gui.sh. Sets up a firewall of the machine's own and checks that the window says what really happens.
check() { if "${@:2}" >/dev/null 2>&1; then echo "ok    $1"; else echo "FAIL  $1"; failed=1; fi; }
cannot() { ! "$@"; }
from_wan() { timeout 3 ip netns exec wan python3 -c 'import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 1.5)' 203.0.113.1 "$1"; }
# Rules without those that are only routine, such as "input allow TCP 22"
rules() {
  netfence request '{"op":"firewall"}' | jq -r '.firewall.lists[] | .hook as $hook | .rules[] | select(.routine | not) |
    [$hook, .owner, .verdict, .traffic.protocol, (.traffic.ports | join(",")), (.traffic.from | join(",")), .target] | map(select(. != "")) | join(" ")'
}
has() { rules | grep -qxF "$1"; }
otherwise() { netfence request '{"op":"firewall"}' | jq -r --arg hook "$1" --arg table "$2" '.firewall.lists[] | select(.hook == $hook and .table == $table).otherwise'; }
map=/home/tester/.config/netfence/map.json

for port in 8022 8023 8024 8025; do python3 -m http.server $port >/dev/null 2>&1 & done
docker run -d --name published -p 8085:5432 alpine:latest nc -lk -p 5432 -e cat >/dev/null
web=$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' published)
check "without a firewall, every port is open" from_wan 8023
before=$(otherwise input filter)
check "and none is reported" test "${before:-allow}" = allow

ufw default deny incoming >/dev/null
ufw allow 8022/tcp >/dev/null
ufw allow from 203.0.113.0/24 to any port 8024 proto tcp >/dev/null
ufw reject from 203.0.113.10 to any port 8026 proto tcp >/dev/null
ufw deny out to 10.9.0.0/16 >/dev/null
ufw --force enable >/dev/null 2>&1
check "UFW blocks by default" test "$(otherwise input filter)" = drop
check "what it allows is listed" has "input UFW allow TCP 8022"
check "and open" from_wan 8022
check "with the addresses it is for" has "input UFW allow TCP 8024 203.0.113.0/24"
check "and open to them" from_wan 8024
check "refusals are told apart" has "input UFW reject TCP 8026 203.0.113.10"
check "what is not listed" cannot sh -c "$(declare -f rules); rules | grep 8023"
check "is closed" cannot from_wan 8023
check "a port that Docker publishes is listed" has "prerouting Docker forward TCP 8085 $web:5432"
check "without the rules that Docker guards every container with" cannot sh -c "$(declare -f rules); rules | grep 'prerouting Docker drop'"
check "and open in spite of UFW" from_wan 8085

nft -f - <<'R'
table inet extra {
  chain first { type filter hook input priority -10; policy accept
    tcp dport vmap { 8024 : jump guard, 8025 : drop }
  }
  chain guard {
    iifname "lo" return
    meta l4proto tcp reject with tcp reset
  }
}
R
check "rules of nftables itself are listed too" has "input nftables drop TCP 8025"
check "across chains" has "input nftables reject TCP 8024"
check "and one more list to get through" cannot from_wan 8024
nft delete table inet extra

nft -s list ruleset >/tmp/rules-before; rules >/dev/null; nft -s list ruleset >/tmp/rules-after
check "looking changes nothing" cmp /tmp/rules-before /tmp/rules-after

click 400 743; shot firewall-layer 3
click 531 426; shot firewall-wire
click 375 27; shot firewall-page
click 318 27; sleep 1
click 160 743; shot firewall-fit
rm -f $map; click 207 743; sleep 1
check "the arrangement is saved" grep -q published $map
check "without the places that only the firewall mentions" cannot grep '"type":"host"' $map
click 400 743; shot firewall-off
