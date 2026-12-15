#!/usr/bin/env bash
# End-to-end tests. Runs as root inside the disposable container started by run.sh, which has its
# own Docker Engine, a pretend internet host and a pretend LAN host. Never run this on a real machine.
set -uo pipefail
[ "${NETFENCE_TEST_SANDBOX:-}" = 1 ] || { echo "refusing to run outside tests/run.sh" >&2; exit 1; }

WAN=203.0.113.10 LAN=192.168.77.10
pass=0 fail=0
ok()   { pass=$((pass + 1)); echo "  ok    $1"; }
bad()  { fail=$((fail + 1)); echo "  FAIL  $1"; }
yes()  { local name=$1; shift; if "$@" >/tmp/out 2>&1; then ok "$name"; else bad "$name"; sed 's/^/          /' /tmp/out | head -5; fi; }
no()   { local name=$1; shift; if "$@" >/tmp/out 2>&1; then bad "$name"; sed 's/^/          /' /tmp/out | head -5; else ok "$name"; fi; }
section() { echo; echo "$1"; }
now()    { awk '{ printf "%d", $1 * 1000 }' /proc/uptime; } # the wall clock jumps under WSL
wait_for() { for _ in $(seq 100); do "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done; echo "timed out: $*" >&2; return 1; }

req()    { netfence request "$1"; }
assign() { req "{\"op\":\"assign_container\",\"name\":\"$1\",\"policy\":$2}" >/dev/null; }
status() { req '{"op":"state"}' | jq -r ".state.containers[]|select(.name==\"$1\").enforcement.$2"; }
get()    { docker exec "$1" wget -T 2 -qO- "http://$2/"; }
lookup() { docker exec "$1" nslookup -timeout=2 "$2"; }
table_in() { nsenter -t "$(docker inspect -f '{{.State.Pid}}' "$1")" -n nft list table inet netfence; }
as_user() { setpriv --reuid=1000 --regid=1000 --init-groups "$@"; }
app()    { (cd /home/tester && HOME=/home/tester timeout -k 2 15 setpriv --reuid=1000 --regid=1000 --init-groups netfence run "$1"); }
put_app() { # id policy command...
  local id=$1 policy=$2; shift 2
  req "$(jq -nc --arg id "$id" --arg p "$policy" '{op:"put_app",app:{id:$id,name:$id,policy:$p,command:$ARGS.positional}}' --args -- "$@")" >/dev/null
}
start_daemon() { netfence daemon --allow-user tester >>/var/log/netfence.log 2>&1 & DAEMON=$!; wait_for netfence status; }

# ---- Pretend networks -------------------------------------------------------------------------
peer() { # name address
  ip netns add "$1"; ip link add "to-$1" type veth peer name eth0 netns "$1"
  ip addr add "${2%.*}.1/24" dev "to-$1"; ip link set "to-$1" up
  ip -n "$1" addr add "$2/24" dev eth0; ip -n "$1" link set eth0 up; ip -n "$1" link set lo up
  ip -n "$1" route add default via "${2%.*}.1"
  mkdir -p "/srv/$1"; echo "hello from $1" >"/srv/$1/index.html"
  for port in 80 8080; do ip netns exec "$1" python3 -m http.server -d "/srv/$1" "$port" >/dev/null 2>&1 & done
}
peer wan $WAN; peer lan $LAN
ip netns exec lan python3 -m http.server -d /srv/lan 53 >/dev/null 2>&1 &
ip netns exec wan dnsmasq --log-queries --log-facility=/tmp/dns.log --no-resolv --no-hosts --local=/example.com/ --host-record=site.example.com,$WAN
echo "nameserver $WAN" >/etc/resolv.conf
mkdir -p /run/dbus && python3 -c 'import socket; socket.socket(socket.AF_UNIX).bind("/run/dbus/system_bus_socket")'

dockerd >/var/log/dockerd.log 2>&1 &
wait_for docker info || { tail -20 /var/log/dockerd.log; exit 1; }
docker load -qi /images.tar >/dev/null
docker network create apps >/dev/null
# A tiny web server; Alpine's busybox has no httpd. It reads the whole request before closing,
# because closing with unread data would reset the connection.
cat >/serve <<'SH'
#!/bin/sh
cr=$(printf '\r')
while read -r line && [ "$line" != "$cr" ] && [ -n "$line" ]; do :; done
printf 'HTTP/1.0 200 OK\r\n\r\nhello from %s\n' "$(hostname)"
SH
chmod +x /serve
run() { local name=$1; shift; docker run -d --name "$name" -v /serve:/serve:ro "$@" alpine:latest nc -lk -p 80 -e /serve >/dev/null; }
ip_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
run web; run db; run compose --network apps; run hostnet --network host; run admin --cap-add NET_ADMIN; run bystander
[ "$(docker ps -q | wc -l)" = 6 ] || { docker ps -a; docker logs web; exit 1; }
yes "test servers answer" get web "$(ip_of db)"
start_daemon
echo "kernel $(uname -r), docker $(docker version -f '{{.Server.Version}}'), $(nft --version)"

# ---- Containers -------------------------------------------------------------------------------
section "Unmanaged containers are left alone"
yes "reaches the internet" get web $WAN
yes "reaches the LAN" get web $LAN
no  "has no rules loaded" table_in web
yes "reaches port 53 on the LAN host" get web $LAN:53

section "Local network only"
assign web '"local-only"'
yes "is enforced" test "$(status web status.state)" = enforced
yes "reaches the LAN" get web $LAN
yes "reaches another container" get web "$(ip_of db)"
no  "cannot reach the internet" get web $WAN
yes "resolves names" lookup web site.example.com
started=$(now); get web $WAN >/dev/null 2>&1; took=$(($(now) - started))
yes "refusal is immediate, not a timeout ($took ms)" test "$took" -lt 700
yes "refused address is recorded" wait_for sh -c "netfence request '{\"op\":\"state\"}' | jq -e '.state.containers[]|select(.name==\"web\").enforcement.blocked[]|select(.ip==\"$WAN\" and .port==80 and .protocol==\"tcp\")'"
yes "warns about NET_RAW" sh -c "netfence request '{\"op\":\"state\"}' | jq -e '.state.containers[]|select(.name==\"web\").enforcement.warnings[]|select(contains(\"NET_RAW\"))'"
yes "other containers are unaffected" get bystander $WAN

section "Internet only"
assign web '"internet-only"'
yes "reaches the internet" get web $WAN
no  "cannot reach the LAN" get web $LAN
no  "cannot reach the host" get web 172.17.0.1

section "Offline, on a network with Docker's embedded DNS"
yes "resolves before" lookup compose site.example.com
assign compose '"offline"'
no  "cannot resolve" lookup compose site.example.com
no  "cannot reach the LAN" get compose $LAN
yes "loopback still works" get compose 127.0.0.1
yes "inbound still works" wget -T 2 -qO- "http://$(ip_of compose)/"
assign compose '"local-only"'
yes "embedded DNS works again when allowed" lookup compose site.example.com

section "Ports, domains, order and inbound rules"
req '{"op":"put_policy","policy":{"id":"custom","name":"Custom","outbound":"deny","inbound":"deny","dns":true,"rules":[
  {"action":"deny","direction":"outbound","protocol":"tcp","peer":{"type":"cidr","cidr":"192.168.77.0/24"},"ports":"8080"},
  {"action":"allow","direction":"outbound","protocol":"tcp","peer":{"type":"private"},"ports":"80,8080"},
  {"action":"allow","direction":"outbound","protocol":"tcp","peer":{"type":"domain","name":"site.example.com"},"ports":"80"},
  {"action":"allow","direction":"inbound","protocol":"tcp","peer":{"type":"container","name":"bystander"},"ports":"80"}]}}' >/dev/null
assign db '"custom"'
DB=$(ip_of db)
yes "allowed port" get db $LAN:80
no  "port 53 is only open towards the resolver" get db $LAN:53
no  "earlier deny wins over later allow" get db $LAN:8080
wait_for get db site.example.com
yes "allowed domain" get db site.example.com
no  "same domain, other port" get db site.example.com:8080
yes "inbound from the named container" get bystander "$DB"
no  "inbound from anyone else" get hostnet "$DB"

section "Several changes in one step"
own() { jq -nc --arg n "$1" --arg peer "$2" '{target:{kind:"container",name:$n},to:{type:"own",policy:{id:("own-"+$n),name:$n,
  owner:{kind:"container",name:$n},outbound:"deny",inbound:"deny",dns:false,rules:[
  {action:"allow",direction:(if $peer=="" then "inbound" else "outbound" end),protocol:"any",
   peer:{type:"container",name:(if $peer=="" then "web" else $peer end)}}]}}}'; }
no  "one bad change rejects them all" netfence request "{\"op\":\"apply\",\"changes\":[$(own web bystander),{\"target\":{\"kind\":\"app\",\"name\":\"nope\"},\"to\":{\"type\":\"unfenced\"}}]}"
yes "and leaves the first one as it was" get web $WAN
req "{\"op\":\"apply\",\"changes\":[$(own web bystander),$(own bystander '')]}" >/dev/null
yes "a wire between two containers opens both ends" get web "$(ip_of bystander)"
no  "and nothing else" get web $LAN
no  "in either direction" get bystander "$(ip_of web)"
req '{"op":"apply","changes":[{"target":{"kind":"container","name":"web"},"to":{"type":"shared","policy":"internet-only"}},{"target":{"kind":"container","name":"bystander"},"to":{"type":"unfenced"}}]}' >/dev/null
yes "own policies are cleaned up" sh -c '! netfence request "{\"op\":\"state\"}" | grep -q own-'

section "Tightening a policy cuts open connections"
docker exec -d bystander sh -c 'while :; do echo tick; sleep 0.2; done | nc -lk -p 9000'
BY=$(ip_of bystander)
assign web '"local-only"'
docker exec -d web sh -c "nc $BY 9000 >/tmp/stream"
size() { docker exec web sh -c 'wc -c </tmp/stream'; }
sleep 2; a=$(size); sleep 1; b=$(size)
yes "stream is flowing ($a then $b bytes)" test "$b" -gt "$a"
assign web '"offline"'; sleep 4; a=$(size); sleep 2; b=$(size)
yes "stream has stopped ($a then $b bytes)" test "$b" -eq "$a"

section "Lifecycle"
assign web '"local-only"'
docker restart -t 0 web >/dev/null
wait_for table_in web
yes "rules return after a container restart" table_in web
no  "and still block" get web $WAN
assign web null
no  "unassigning removes the rules" table_in web
yes "and restores access" get web $WAN
assign admin '"offline"'
docker exec admin true; nsenter -t "$(docker inspect -f '{{.State.Pid}}' admin)" -n nft delete table inet netfence
netfence status >/dev/null; sleep 5
yes "deleted rules are restored" table_in admin
yes "warns about NET_ADMIN" sh -c "netfence request '{\"op\":\"state\"}' | jq -e '.state.containers[]|select(.name==\"admin\").enforcement.warnings[]|select(contains(\"NET_ADMIN\"))'"

section "Host networking is refused"
assign hostnet '"offline"'
yes "reports a failure" test "$(status hostnet status.state)" = failed
no  "the host itself gets no rules" nft list table inet netfence
yes "the host still has network" wget -T 2 -qO- http://$WAN/

# ---- Applications -----------------------------------------------------------------------------
section "Applications"
put_app fetch-wan internet-only curl -sm 3 http://site.example.com/
put_app fetch-lan internet-only curl -sm 3 http://$LAN/
put_app whoami offline sh -c 'id -u; id -G; pwd; ip -o link | wc -l'
put_app code offline sh -c 'exit 7'
put_app sleeper internet-only sleep 300
put_app forker offline sh -c 'sleep 3 & echo started'
put_app stubborn offline sh -c 'trap "" TERM; while :; do sleep 0.2; done'
put_app missing offline /no/such/program
as_user sleep 1000 & # a process outside the fence, owned by the same user
put_app escape offline sh -c '
  for p in /proc/[0-9]*; do curl -sm 2 --unix-socket $p/root/run/docker.sock http://d/version >/dev/null && echo "DOCKER via $p"; done
  curl -sm 2 --unix-socket /run/docker.sock http://d/version && echo DOCKER
  netfence status && echo DAEMON
  test -S /run/dbus/system_bus_socket && echo DBUS
  sudo -n true && echo SUDO
  umount /run/netfence && echo UMOUNT
  unshare -Urmn sh -c "umount /run/netfence || curl -sm 2 http://'$WAN'/" && echo USERNS
  nsenter -t 1 -n true && echo NSENTER
  nft flush ruleset && echo NFT
  true'
yes "reaches an allowed site by name" app fetch-wan
no  "is refused elsewhere" app fetch-lan
echo "  id:   $(app whoami | tr '\n' ' ')"
yes "runs as the calling user, in their directory" sh -c '[ "$(cd /home/tester && setpriv --reuid=1000 --regid=1000 --init-groups netfence run whoami | sed -n "1p;3p" | tr "\n" " ")" = "1000 /home/tester " ]'
yes "loses the docker group" sh -c 'id -G tester | grep -qw "$(stat -c %g /run/docker.sock)" && ! (setpriv --reuid=1000 --regid=1000 --init-groups netfence run whoami | sed -n 2p | grep -qw "$(stat -c %g /run/docker.sock)")'
app code; code=$?
yes "passes on the exit code" test "$code" = 7
app escape >/tmp/escape 2>/tmp/escape.err
yes "no way out through sockets, sudo, mounts or namespaces" test ! -s /tmp/escape
sed 's/^/          /' /tmp/escape /tmp/escape.err
started=$(now); app forker >/dev/null; took=$(($(now) - started))
yes "background children are not killed early ($took ms)" test "$took" -ge 3000
app missing 2>/tmp/missing
yes "explains a missing program" grep -q "No such file" /tmp/missing
as_user netfence request '{"op":"launch","app":"stubborn","env":[["PATH","/usr/bin"]],"cwd":null}' >/dev/null
netfence request '{"op":"stop_app","id":"stubborn"}' >/dev/null
yes "an app that ignores SIGTERM is killed" wait_for sh -c '! ip netns list | grep -q netfence-stubborn'
no  "refuses to run as root" netfence run whoami
put_app fetch-container custom curl -sm 3 "http://$BY/"
yes "reaches a container when allowed" app fetch-container

req='{"op":"launch","app":"sleeper","env":[["PATH","/usr/bin"]],"cwd":null}'
as_user netfence request "$req" >/dev/null
yes "runs detached" pgrep -u 1000 -fx 'sleep 300'
kill "$DAEMON"; wait "$DAEMON" 2>/dev/null
yes "survives a daemon restart" pgrep -u 1000 -fx 'sleep 300'
yes "stays fenced while the daemon is down" ip netns exec netfence-sleeper nft list table inet netfence
start_daemon
yes "is picked up again, as one process" test "$(netfence request '{"op":"state"}' | jq .state.apps.sleeper.processes)" = 1
yes "containers are still enforced" test "$(status db status.state)" = enforced
req '{"op":"stop_app","id":"sleeper"}' >/dev/null
wait_for sh -c '! ip netns list | grep -q netfence-'
no  "stopping removes the namespace" sh -c 'ip netns list | grep netfence-'
(app sleeper & echo $! >/tmp/pid; wait) 2>/dev/null &
wait_for pgrep -u 1000 -fx 'sleep 300'; pkill -u 1000 -f 'netfence run sleeper'
wait_for sh -c '! pgrep -u 1000 -fx "sleep 300"'
no  "Ctrl-C on the client ends the application" pgrep -u 1000 -fx 'sleep 300'

. /tests/vpn.sh

section "Changes on trial"
change() { echo "{\"op\":\"$1\",\"changes\":[{\"target\":$2,\"to\":$3}]${4:-}}"; }
trial='{"kind":"container","name":"bystander"}'; offline='{"type":"shared","policy":"offline"}'
yes "reaches the internet before" get bystander $WAN
yes "a change can be tried" netfence request "$(change try "$trial" "$offline" ',"seconds":4')"
no  "it is in force" get bystander $WAN
yes "the time left is shown" sh -c 'netfence status | grep "undone in"'
no  "nothing else can be changed meanwhile" netfence request '{"op":"assign_container","name":"db","policy":null}'
no  "it is not saved yet" jq -e .containers.bystander /etc/netfence/config.json
sleep 5
yes "without an answer it is undone" get bystander $WAN
no  "and then cannot be kept" netfence request '{"op":"keep"}'
netfence request "$(change try "$trial" "$offline" ',"seconds":60')" >/dev/null
yes "it can be undone at once" netfence request '{"op":"revert"}'
yes "which works" get bystander $WAN
netfence request "$(change try "$trial" "$offline" ',"seconds":60')" >/dev/null
kill "$DAEMON"; wait "$DAEMON" 2>/dev/null; start_daemon
yes "a restart undoes it too" wait_for get bystander $WAN
netfence request "$(change try "$trial" "$offline" ',"seconds":4')" >/dev/null
yes "it can be kept" netfence request '{"op":"keep"}'
sleep 5
no  "and then it stays" get bystander $WAN
yes "and is saved" jq -e .containers.bystander /etc/netfence/config.json
yes "the relay answers line by line" sh -c 'printf "%s\n" "{\"op\":\"state\"}" "{\"op\":\"keep\"}" | netfence relay | wc -l | grep -qx 2'
no  "the relay starts no programs" sh -c 'echo "{\"op\":\"launch\",\"app\":\"code\",\"env\":[],\"cwd\":null}" | netfence relay | grep -v "only be started on the server"'

section "Access control and cleanup"
no  "other users cannot use the daemon" setpriv --reuid=1001 --regid=1001 --clear-groups netfence status
no  "a policy in use cannot be deleted" netfence request '{"op":"delete_policy","id":"custom"}'
no  "ruleset syntax in names is rejected" netfence request '{"op":"assign_container","name":"x; flush ruleset","policy":"offline"}'
kill "$DAEMON"; wait "$DAEMON" 2>/dev/null
yes "cleanup succeeds" netfence cleanup
no  "cleanup removes tunnels" sh -c 'ip netns list | grep nftun-'
no  "cleanup removes the host table" nft list table inet netfence_host
no  "cleanup removes the iptables exceptions" sh -c 'iptables-save | grep nfv'

echo; echo "$pass passed, $fail failed"
[ "$fail" = 0 ] || { echo "--- daemon log"; tail -30 /var/log/netfence.log; exit 1; }
