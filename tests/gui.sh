#!/usr/bin/env bash
# Drives the real GUI against a live daemon under a virtual display and saves screenshots to
# tests/shots. Started through run.sh, like enforce.sh.
set -uo pipefail
[ "${NETFENCE_TEST_SANDBOX:-}" = 1 ] || { echo "refusing to run outside tests/run.sh" >&2; exit 1; }
wait_for() { for _ in $(seq 100); do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done; echo "timed out: $*" >&2; return 1; }
shots=/tests/shots; mkdir -p $shots; rm -f $shots/*

ip netns add wan; ip link add to-wan type veth peer name eth0 netns wan
ip addr add 203.0.113.1/24 dev to-wan; ip link set to-wan up
ip -n wan addr add 203.0.113.10/24 dev eth0; ip -n wan link set eth0 up; ip -n wan route add default via 203.0.113.1
ip netns exec wan python3 -m http.server 443 >/dev/null 2>&1 &
umask 077; wg genkey >/tmp/server.key; wg genkey >/tmp/client.key
ip -n wan link add wg0 type wireguard
ip netns exec wan wg set wg0 listen-port 51820 private-key /tmp/server.key peer "$(wg pubkey </tmp/client.key)" allowed-ips 10.64.0.2/32
ip -n wan addr add 10.64.0.1/24 dev wg0; ip -n wan link set wg0 up
umask 022; dockerd >/var/log/dockerd.log 2>&1 &
wait_for docker info; docker load -qi /images.tar >/dev/null
for name in shop-web shop-db shop-worker metrics; do docker run -d --name $name alpine:latest nc -lk -p 5432 -e cat >/dev/null; done
docker run -d --name vpn --network host alpine:latest sleep 9999 >/dev/null
docker create --name backup alpine:latest true >/dev/null
netfence daemon --allow-user tester 2>/var/log/netfence.log &
wait_for netfence status
req() { netfence request "$1" >/dev/null; }
req '{"op":"put_policy","policy":{"id":"shop","name":"Shop backend","outbound":"deny","inbound":"allow","dns":true,"rules":[
 {"action":"allow","direction":"outbound","protocol":"tcp","peer":{"type":"container","name":"shop-db"},"ports":"5432","note":"Database"},
 {"action":"allow","direction":"outbound","protocol":"tcp","peer":{"type":"domain","name":"api.example.com"},"ports":"443","note":"Payments"},
 {"action":"deny","direction":"inbound","protocol":"any","peer":{"type":"internet"},"note":""}]}}'
req '{"op":"assign_container","name":"shop-web","policy":"shop"}'
req '{"op":"assign_container","name":"shop-db","policy":"offline"}'
req '{"op":"assign_container","name":"vpn","policy":"offline"}'
req '{"op":"put_app","app":{"id":"browser","name":"Browser","command":["sleep","500"],"policy":"internet-only"}}'
db=$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' shop-db)
docker exec shop-web sh -c "echo hi | nc -w 1 $db 5432; nc -w 1 203.0.113.10 443; nc -w 1 203.0.113.10 443; nc -w 1 192.168.9.9 22" </dev/null >/dev/null 2>&1

[ "${1:-}" != remote-steps.sh ] || . /tests/remote-setup.sh
export DISPLAY=:9 LIBGL_ALWAYS_SOFTWARE=1 HOME=/home/tester
Xvfb :9 -screen 0 1280x780x24 >/dev/null 2>&1 &
wait_for xdpyinfo
NETFENCE_THEME=${2:-dark} setpriv --reuid=1000 --regid=1000 --init-groups netfence-gui >/var/log/gui.log 2>&1 &
gui=$!
wait_for xdotool search --name Netfence || { cat /var/log/gui.log; exit 1; }
sleep 4
# There is no window manager here to give it the keyboard.
xdotool search --name Netfence windowfocus
shot() { sleep "${2:-2.5}"; import -window root "$shots/$1.png"; }
click() { xdotool mousemove "$1" "$2"; sleep 0.2; xdotool click 1; sleep 0.4; }
# drag x y x y [name]: moves in steps as a hand would, with a picture just before letting go
drag() {
  xdotool mousemove $1 $2; sleep 0.2; xdotool mousedown 1; sleep 0.1
  for i in $(seq 12); do xdotool mousemove $(($1 + ($3 - $1) * i / 12)) $(($2 + ($4 - $2) * i / 12)); sleep 0.03; done
  sleep 0.3; [ -z "${5:-}" ] || shot "$5" 0; xdotool mouseup 1; sleep 0.4
}
failed=0
. "/tests/${1:-gui-steps.sh}"
kill -0 $gui || { echo "the GUI died"; cat /var/log/gui.log; failed=1; }
[ $failed = 0 ] || { netfence status; cat /var/log/netfence.log; }
exit $failed
