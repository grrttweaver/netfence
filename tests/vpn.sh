# Sourced by enforce.sh: tunnels of our own, and VPNs that run on the machine independently.

# Answers with the address the visitor comes from, which tells the ways apart.
cat >/visitor.py <<'PY'
import http.server, sys
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(self.client_address[0].encode() + b"\n")
    def log_message(self, *args): pass
http.server.ThreadingHTTPServer(("", int(sys.argv[1])), Handler).serve_forever()
PY
key() { wg genkey | tee "/tmp/$1.key" | wg pubkey >"/tmp/$1.pub"; }
seen_as() { docker exec "$1" wget -T 4 -qO- "http://$2/"; } # container host:port
is() { [ "$("${@:2}" 2>&1)" = "$1" ]; }
wire() { # policy peer-json
  req "{\"op\":\"put_policy\",\"policy\":{\"id\":\"$1\",\"name\":\"$1\",\"outbound\":\"${3:-deny}\",\"inbound\":\"allow\",\"dns\":true,\"rules\":[
    {\"action\":\"allow\",\"direction\":\"outbound\",\"protocol\":\"any\",\"peer\":$2,\"note\":\"\"}]}}" >/dev/null
}

section "WireGuard tunnels"
# The VPN server sits on the pretend internet and hands out 10.64.0.0/24.
key server; key client
ip -n wan link add wg0 type wireguard
ip netns exec wan wg set wg0 listen-port 51820 private-key /tmp/server.key peer "$(cat /tmp/client.pub)" allowed-ips 10.64.0.2/32
ip -n wan addr add 10.64.0.1/24 dev wg0; ip -n wan link set wg0 up
ip netns exec wan python3 /visitor.py 81 &
tunnel="$(jq -nc --arg key "$(cat /tmp/client.key)" --arg pub "$(cat /tmp/server.pub)" '{op:"put_tunnel",tunnel:{id:"home",name:"Home",
  private_key:$key,addresses:["10.64.0.2/32"],dns:["10.64.0.1"],
  peers:[{public_key:$pub,endpoint:"site.example.com:51820",allowed_ips:["0.0.0.0/0"],keepalive:25}]}}')"
yes "a tunnel can be added" netfence request "$tunnel"
no  "its private key is never handed out" sh -c "netfence request '{\"op\":\"state\"}' | grep -F '$(cat /tmp/client.key)'"
no  "an unused tunnel is not running" sh -c 'ip netns list | grep nftun-'

run roam-a -p 8090:80; run roam-b --network apps
yes "without a tunnel, traffic leaves directly" is 203.0.113.1 seen_as roam-a "$WAN:81"
wire roam '{"type":"tunnel","id":"home"}'
assign roam-a '"roam"'; assign roam-b '"roam"'
yes "a wired container is seen at the other end of the tunnel" wait_for is 10.64.0.2 seen_as roam-a "$WAN:81"
yes "a second container shares the same tunnel" wait_for is 10.64.0.2 seen_as roam-b "$WAN:81"
both() { for c in roam-a roam-b; do seen_as $c "$WAN:81" & done | grep -c 10.64.0.2; }
yes "both at once" is 2 both
no  "the local network is out of reach" get roam-a $LAN
yes "names are looked up through the tunnel" lookup roam-a site.example.com
yes "and by Docker's own resolver too" lookup roam-b site.example.com
lookup roam-a only-a.example.com >/dev/null; lookup roam-b only-b.example.com >/dev/null
yes "no question took another way" sh -c 'for c in a b; do grep "only-$c" /tmp/dns.log | grep -q "from 10.64.0.2" || exit 1; done; ! grep "only-" /tmp/dns.log | grep " from " | grep -v "from 10.64.0.2"'
yes "containers still find each other by name" lookup roam-b compose
no  "but such a question cannot smuggle out another name" lookup roam-b compose.example.com
yes "published ports still answer the outside" ip netns exec lan curl -sfm 3 http://192.168.77.1:8090/
no  "no key inside the container" sh -c 'docker exec roam-a ip link | grep -i wireguard'
yes "the last contact is reported" sh -c 'netfence status | grep "^tunnel.*last contact"'

put_app roam-app roam curl -sm 4 "http://$WAN:81/"
yes "an application goes through it from its first connection" is 10.64.0.2 app roam-app

put_app roam-names roam curl -sm 4 "http://site.example.com:81/"
yes "which looks names up there as well" is 10.64.0.2 app roam-names

docker network create --ipv6 --subnet fd00:6::/64 six >/dev/null; run roam-six --network six
route6() { nsenter -t "$(docker inspect -f '{{.State.Pid}}' roam-six)" -n ip -6 route get 2001:db8::1; }
yes "a container with IPv6 has a way out" route6
wire roam '{"type":"tunnel","id":"home"}' allow
assign roam-six '"roam"'
no  "which a tunnel for everything closes" route6
yes "but not for its neighbours" nsenter -t "$(docker inspect -f '{{.State.Pid}}' roam-six)" -n ip -6 route get fd00:6::1
docker rm -f roam-six >/dev/null
yes "even where other traffic is allowed" is 10.64.0.2 seen_as roam-a "$WAN:81"
kill "$DAEMON"; wait "$DAEMON" 2>/dev/null
ip netns del nftun-home
# The kernel takes the namespace down in the background, so look all the way through.
gone() { for _ in 1 2 3 4 5 6; do seen_as roam-a "$WAN:81"; sleep 0.3; done; }
no  "a tunnel that goes away never leaks" bash -c "$(declare -f seen_as gone); WAN=$WAN; gone 2>/dev/null | grep 203.0.113.1"
no  "and then lets nothing through" seen_as roam-a "$WAN:81"
start_daemon
yes "and is brought back" wait_for is 10.64.0.2 seen_as roam-a "$WAN:81"

no  "a tunnel in use cannot be deleted" netfence request '{"op":"delete_tunnel","id":"home"}'
assign roam-a null; wire roam '{"type":"internet"}'
yes "without the wire, traffic leaves directly again" wait_for is 203.0.113.1 seen_as roam-a "$WAN:81"
yes "also for a container that stays fenced" wait_for is 203.0.113.1 seen_as roam-b "$WAN:81"
yes "the idle tunnel stops" wait_for sh -c '! ip netns list | grep -q nftun-'
yes "and can be deleted" netfence request '{"op":"delete_tunnel","id":"home"}'

section "VPNs on this machine"
# A real WireGuard mesh. Only the client program that describes it is a stand-in.
key me; key nas
ip netns add mesh; ip link add to-mesh type veth peer name eth0 netns mesh
ip addr add 198.18.0.1/24 dev to-mesh; ip link set to-mesh up
ip -n mesh addr add 198.18.0.10/24 dev eth0; ip -n mesh link set eth0 up; ip -n mesh link set lo up
ip -n mesh link add wt0 type wireguard
ip netns exec mesh wg set wt0 listen-port 51821 private-key /tmp/nas.key peer "$(cat /tmp/me.pub)" allowed-ips 100.92.0.1/32
ip -n mesh addr add 100.92.0.7/16 dev wt0; ip -n mesh addr add 100.92.0.8/16 dev wt0; ip -n mesh link set wt0 up
ip netns exec mesh python3 /visitor.py 80 &
ip link add wt0 type wireguard
wg set wt0 private-key /tmp/me.key peer "$(cat /tmp/nas.pub)" allowed-ips 100.92.0.0/16 endpoint 198.18.0.10:51821
ip addr add 100.92.0.1/16 dev wt0; ip link set wt0 up
cat >/usr/local/bin/netbird <<'SH'
#!/bin/sh
echo '{"peers":{"total":2,"connected":2,"details":[
  {"fqdn":"nas.netbird.cloud","netbirdIp":"100.92.0.7","status":"Connected"},
  {"fqdn":"printer.netbird.cloud","netbirdIp":"100.92.0.8","status":"Connected"}]},"netbirdIp":"100.92.0.1/16"}'
SH
chmod +x /usr/local/bin/netbird
vpn() { req '{"op":"state"}' | jq -r ".state.vpns[]|select(.interface==\"wt0\")|$1"; }
devices_known() { [ "$(vpn '.devices|length')" = 2 ]; }
for _ in 1 2 3; do devices_known && break; wait_for devices_known; done 2>/dev/null
yes "NetBird and its devices are found" is "NetBird 100.92.0.1 100.92.0.0/16 2" vpn '"\(.kind) \(.address) \(.ranges|join(",")) \(.devices|length)"'

wire mesh '{"type":"device","name":"nas.netbird.cloud"}'
assign roam-a '"mesh"'
yes "a device is reached by its name in the VPN" wait_for is 100.92.0.1 seen_as roam-a 100.92.0.7:80
no  "other devices are not" seen_as roam-a 100.92.0.8:80
wire mesh '{"type":"vpn","interface":"wt0"}'
yes "a wire to the whole VPN reaches all of them" wait_for is 100.92.0.1 seen_as roam-a 100.92.0.8:80
no  "but nothing else" get roam-a $WAN
put_app mesh-app mesh curl -sm 4 http://100.92.0.7/
yes "applications can use it as well" is 100.92.0.1 app mesh-app
ip link del wt0
yes "a VPN that is down is pointed out" wait_for sh -c 'netfence request "{\"op\":\"state\"}" | grep -q "VPN .*wt0.* is down"'
docker rm -f roam-a roam-b >/dev/null
