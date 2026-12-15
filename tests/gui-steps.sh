# Sourced by gui.sh. Works the map with the mouse and checks that real traffic follows.
check() { if "${@:2}" >/dev/null 2>&1; then echo "ok    $1"; else echo "FAIL  $1"; failed=1; fi; }
cannot() { ! "$@"; }
address() { docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' "$1"; }
reach() { docker exec "$1" nc -z -w 1 "$2" "$3" </dev/null; }
apply() { click 1195 27; sleep 2; }
db=$(address shop-db); metrics=$(address metrics)

shot map
check "an unrestricted container reaches another" reach shop-worker "$metrics" 5432

drag 510 544 700 150 drawing-a-wire
xdotool type 5432; shot wire-drawn 1
check "a wire has no effect before it is applied" reach shop-worker "$metrics" 5432
apply; shot applied
check "after applying, the wire lets traffic through" reach shop-worker "$db" 5432
check "and everything without a wire is blocked" cannot reach shop-worker "$metrics" 5432
check "the arrangement is saved" test -s /home/tester/.config/netfence/map.json

click 395 169; shot blocked
check "what was blocked stays blocked" cannot reach shop-web 203.0.113.10 443
click 1218 683; shot allowed 1
apply
check "allowing it from the list lets it through" reach shop-web 203.0.113.10 443

click 569 348; xdotool key Delete; shot wire-deleted 1
apply
check "deleting a wire closes the connection again" cannot reach shop-worker "$db" 5432

click 395 257; click 968 150; shot app-running 3
check "Start runs the app" pgrep -u 1000 -fx 'sleep 500'
check "in a network of its own" test "$(ip netns identify "$(pgrep -u 1000 -fx 'sleep 500')")" = netfence-browser

click 900 740
drag 80 449 740 560 dragging-an-app; sleep 0.5
xdotool type Mail; xdotool key Tab; xdotool type 'sleep 600'; shot new-app 0.5
xdotool key Return; shot app-added
check "a dropped app is added" sh -c 'netfence status | grep -i mail'

# Who the machine on the internet sees when this container connects
seen_as() { timeout 6 ip netns exec wan python3 -c '
import socket, sys
s = socket.create_server(("", 9000)); s.settimeout(5); print(s.accept()[1][0])' >/tmp/seen & sleep 0.5; reach "$1" 203.0.113.10 9000; wait $!; cat /tmp/seen; }
click 900 740; xdotool key Escape
drag 80 408 740 690; sleep 0.5
xdotool type Home; xdotool key Tab
xclip -selection clipboard >/dev/null <<CONF
[Interface]
PrivateKey = $(cat /tmp/client.key)
Address = 10.64.0.2/32
PostUp = touch /tmp/never
[Peer]
PublicKey = $(wg pubkey </tmp/server.key)
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.10:51820
CONF
xdotool key ctrl+v
shot new-tunnel 0.5
click 431 595; shot tunnel-added
check "a pasted configuration becomes a tunnel" sh -c 'netfence status | grep "^tunnel *home"'
check "but nothing in it is run" test ! -e /tmp/never
check "an unwired container connects directly" test "$(seen_as metrics)" = 203.0.113.1
click 900 740
drag 510 553 740 697; shot tunnel-wired 1
apply; shot tunnel-applied 1
check "a wired one comes out of the tunnel" test "$(seen_as shop-worker)" = 10.64.0.2
click 740 697; shot tunnel-in-use 3
