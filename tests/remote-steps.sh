# Sourced by gui.sh. Adds a server, changes it over SSH and then cuts off the only way to it.
unset NETFENCE_SOCKET
check() { if "${@:2}" >/dev/null 2>&1; then echo "ok    $1"; else echo "FAIL  $1"; failed=1; fi; }
cannot() { ! "$@"; }
login() { sudo -u tester ssh -o BatchMode=yes -o ConnectTimeout=3 "tester@$gate" true; }
shot no-local-daemon
click 190 27; shot servers 0.5
click 165 110; sleep 0.5
xdotool type "tester@$gate"; xdotool key Tab; xdotool type "Shop server"; shot add-server 0.5
xdotool key Return; shot unknown-server 5
ssh-keyscan "$gate" 2>/dev/null | sudo -u tester tee /home/tester/.ssh/known_hosts >/dev/null
check "the way in works" login
click 640 345; shot connected 4
reach() { docker exec "$1" nc -z -w 1 "$2" "$3" </dev/null; }
address() { docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' "$1"; }
policy() { netfence status | awk -v n="$1" '$2 == n { print $3 }'; }
db=$(address shop-db); metrics=$(address metrics)
check "the window is connected" pgrep -f "netfence relay"

drag 524 588 738 116; click 1195 27; shot on-trial 3
check "a change is in force right away" cannot reach shop-worker "$metrics" 5432
click 1118 27; sleep 32; shot kept 0
check "and stays once it is kept" cannot reach shop-worker "$metrics" 5432
check "in writing" jq -e '.containers["shop-worker"]' /etc/netfence/config.json

drag 524 408 738 116; click 1195 27; sleep 2
check "a mistake cuts off the only way in" cannot login
shot cut-off 4
shot no-connection 10
sleep 12
check "the server takes it back by itself" wait_for login
check "and nothing is left of it" test "$(policy gate)" = -
shot back-again 5
kill -9 "$gui"; sleep 2
check "a window that crashes leaves nothing running" cannot pgrep -f 'netfence relay'
gui=$$
