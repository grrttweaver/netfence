#!/usr/bin/env bash
# Install the netfence daemon into the virtual machine of Docker Desktop, to fence in the containers there.
# "packaging/install.sh" runs this on a Mac. It needs Docker and nothing else, and no sudo:
#   packaging/docker-desktop.sh            (or: packaging/docker-desktop.sh uninstall)
# Run it again to update. The policies are in the volume "netfence" and survive both.
set -euo pipefail
cd "$(dirname "$0")/.."
label=app.netfence.daemon

docker info >/dev/null 2>&1 || { echo "Docker is not running, or not installed." >&2; exit 1; }
installed="$(docker ps -aq --filter "label=$label" --filter name='^/netfence$')"
# Only ever replace what is ours.
if [ -z "$installed" ] && docker container inspect netfence >/dev/null 2>&1; then
  echo "There is a container named \"netfence\" already that is not this daemon. Rename it first." >&2
  exit 1
fi

if [ "${1:-}" = uninstall ]; then
  [ -z "$installed" ] || docker rm -f netfence >/dev/null
  echo "Removed. Containers shed their rules when they restart."
  echo "Your policies are still in the volume \"netfence\". To delete them as well: docker volume rm netfence"
  exit 0
fi

echo "Building the daemon (takes some minutes the first time)"
docker build -q -t netfence:local -f packaging/daemon.Dockerfile . >/dev/null
[ -z "$installed" ] || docker rm -f netfence >/dev/null
# It has to enter the network of other containers, which takes root and the process ids of the whole virtual
# machine. Like anything that may start containers, it could therefore read the folders Docker Desktop shares.
docker run -d --name netfence --restart unless-stopped --privileged --pid=host --network=host \
  -v /var/run/docker.sock:/var/run/docker.sock -v netfence:/etc/netfence netfence:local >/dev/null

for _ in $(seq 50); do
  if docker exec netfence netfence status >/dev/null 2>&1; then
    echo "Installed. Open Netfence and pick \"This computer\"."
    exit 0
  fi
  sleep 0.2
done
echo "The daemon does not answer. Its last words:" >&2
docker logs --tail 20 netfence >&2
exit 1
