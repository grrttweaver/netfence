#!/usr/bin/env bash
# End-to-end test of the daemon inside Docker Desktop, on the real thing: run it on a Mac. It installs the daemon,
# tries it on containers of its own and removes everything again. It stops if netfence is installed already,
# because two daemons would undo each other's rules. Other containers are not touched.
set -uo pipefail
cd "$(dirname "$0")/.."
if docker container inspect netfence >/dev/null 2>&1 || docker volume inspect netfence >/dev/null 2>&1; then
  echo "netfence is installed here already, or its policies are (container or volume \"netfence\"). Not touching them." >&2
  exit 1
fi

pass=0 fail=0 out="$(mktemp -d)"
ok()   { pass=$((pass + 1)); echo "  ok    $1"; }
bad()  { fail=$((fail + 1)); echo "  FAIL  $1"; sed 's/^/          /' "$out/last" | head -5; }
yes()  { local name=$1; shift; if "$@" >"$out/last" 2>&1; then ok "$name"; else bad "$name"; fi; }
no()   { local name=$1; shift; if "$@" >"$out/last" 2>&1; then bad "$name"; else ok "$name"; fi; }
section() { echo; echo "$1"; }
wait_for() { for _ in $(seq 60); do "$@" >/dev/null 2>&1 && return 0; sleep 0.25; done; echo "timed out: $*" >&2; return 1; }

T=nftest
names=("$T-web" "$T-api" "$T-vpn")
clean_up() {
  [ -z "${server:-}" ] || { kill "$server"; wait "$server"; } 2>/dev/null
  docker rm -f "${names[@]}" >/dev/null 2>&1
  docker network rm "$T" >/dev/null 2>&1
  packaging/install.sh uninstall >/dev/null 2>&1
  docker volume rm netfence >/dev/null 2>&1
  rm -rf "$out"
}
trap clean_up EXIT

req()    { docker exec netfence netfence request "$1"; }
assign() { req "{\"op\":\"assign_container\",\"name\":\"$1\",\"policy\":$2}" >/dev/null; }
enforced() { docker exec netfence netfence status | grep -E "^container +$1 .* enforced"; }
policy() { # inbound peer-json
  req "{\"op\":\"put_policy\",\"policy\":{\"id\":\"custom\",\"name\":\"Custom\",\"outbound\":\"deny\",\"inbound\":\"$1\",\"dns\":true,\"rules\":[$2]}}" >/dev/null
}
rule()   { echo "{\"action\":\"allow\",\"direction\":\"$1\",\"protocol\":\"any\",\"peer\":$2}"; }
get()    { docker exec "$1" wget -T 3 -qO- "http://$2/"; }
lookup() { docker exec "$1" nslookup -timeout=3 example.com; }

section "Installing"
packaging/install.sh || exit 1
yes "installing again updates it" packaging/install.sh
no  "the daemon is not on its own map" sh -c 'docker exec netfence netfence status | grep -E "^container +netfence "'

docker network create "$T" >/dev/null
serve='while :; do printf "HTTP/1.0 200 OK\r\n\r\nhello\n" | nc -l -p 80 >/dev/null; done'
# One on Docker's default network and one on a network of its own, which look up names in different ways.
docker run -d --name "$T-web" -p 127.0.0.1:18480:80 alpine:latest sh -c "$serve" >/dev/null
docker run -d --name "$T-api" --network "$T" alpine:latest sh -c "$serve" >/dev/null
python3 -m http.server 18481 --bind 127.0.0.1 -d "$out" >/dev/null 2>&1 & server=$!
mac=host.docker.internal:18481

section "Unmanaged containers are left alone"
yes "reaches the internet" get "$T-web" example.com
yes "reaches this computer" get "$T-web" "$mac"
yes "answers this computer" curl -sfm 3 http://127.0.0.1:18480/

section "Offline"
assign "$T-web" '"offline"'; assign "$T-api" '"offline"'
yes "is enforced" enforced "$T-web"
no  "cannot reach the internet" get "$T-web" 1.1.1.1
no  "cannot look up names" lookup "$T-web"
no  "cannot look up names on a network of its own either" lookup "$T-api"
no  "cannot reach this computer" get "$T-web" 192.168.65.254:18481

section "Internet only"
assign "$T-web" '"internet-only"'; assign "$T-api" '"internet-only"'
yes "reaches the internet by name" get "$T-web" example.com
yes "so does one on a network of its own" get "$T-api" example.com
no  "cannot reach this computer" get "$T-web" "$mac"

section "\"This machine\" is this computer"
policy allow "$(rule outbound '{"type":"host"}')"; assign "$T-web" '"custom"'
yes "reaches this computer" wait_for get "$T-web" "$mac"
no  "but not the internet" get "$T-web" 1.1.1.1
policy deny ""
no  "inbound connections from this computer can be refused" curl -sfm 3 http://127.0.0.1:18480/
policy deny "$(rule inbound '{"type":"host"}')"
yes "or allowed" wait_for curl -sfm 3 http://127.0.0.1:18480/

section "Between containers"
docker network connect "$T" "$T-web"
api='{"type":"container","name":"'$T-api'"}'
policy allow "$(rule outbound "$api")"
yes "reaches the one it is wired to" wait_for get "$T-web" "$T-api"
no  "but not the internet" get "$T-web" 1.1.1.1

section "The daemon comes and goes"
docker stop netfence >/dev/null
no  "rules stay in force without it" get "$T-web" 1.1.1.1
docker restart "$T-api" >/dev/null
docker start netfence >/dev/null
yes "policies are still there afterwards" wait_for enforced "$T-web"
yes "and apply to what started in the meantime" wait_for enforced "$T-api"

section "The line the window uses"
relay() { printf '%s\n' '{"op":"state"}' '{"op":"launch","app":"x","env":[],"cwd":null}' '{"op":"state"}' | docker exec -i netfence netfence relay; }
relay >"$out/relay"
yes "answers several requests" test "$(grep -c '"result":"state"' "$out/relay")" = 2
yes "starts no applications" grep -q "can only be started on the server" "$out/relay"

section "WireGuard tunnels"
docker run -d --name "$T-vpn" --cap-add NET_ADMIN --entrypoint sh netfence:local -c '
  wg genkey >/s; wg genkey >/c; wg pubkey </c >/c.pub; wg pubkey </s >/s.pub
  ip link add wg0 type wireguard; wg set wg0 listen-port 51820 private-key /s peer "$(cat /c.pub)" allowed-ips 10.64.0.2/32
  ip addr add 10.64.0.1/24 dev wg0; ip link set wg0 up; touch /ready; exec sleep 3600' >/dev/null
wait_for docker exec "$T-vpn" test -e /ready
key() { docker exec "$T-vpn" cat "$1"; }
address="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$T-vpn")"
req "{\"op\":\"put_tunnel\",\"tunnel\":{\"id\":\"home\",\"name\":\"Home\",\"private_key\":\"$(key /c)\",\"addresses\":[\"10.64.0.2/32\"],\"dns\":[],
  \"peers\":[{\"public_key\":\"$(key /s.pub)\",\"endpoint\":\"$address:51820\",\"allowed_ips\":[\"10.64.0.0/24\"],\"keepalive\":5}]}}" >/dev/null
no  "the other end is out of reach without it" docker exec "$T-api" ping -c1 -W2 10.64.0.1
policy allow "$(rule outbound '{"type":"tunnel","id":"home"}')"; assign "$T-api" '"custom"'
yes "a wired container gets through" wait_for docker exec "$T-api" ping -c1 -W2 10.64.0.1
docker restart netfence >/dev/null
yes "also after the daemon was restarted" wait_for docker exec "$T-api" ping -c1 -W2 10.64.0.1

section "Letting go"
assign "$T-web" null
yes "an unassigned container is free again" wait_for get "$T-web" 1.1.1.1
yes "uninstalling works" packaging/install.sh uninstall
yes "and keeps the policies" docker volume inspect netfence

echo; echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
