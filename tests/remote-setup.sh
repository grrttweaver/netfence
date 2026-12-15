# Sourced by gui.sh before the window starts. The machine gets an SSH server that the window can only
# reach through a container, the way some people reach theirs through a VPN or proxy in Docker.
umask 022; mkdir -p /run/sshd; ssh-keygen -A >/dev/null; /usr/sbin/sshd
ln -s /opt/netfence/netfence /usr/local/bin/netfence
usermod -p '*' tester
install -d -o tester -g "$(id -g tester)" -m 700 /home/tester/.ssh
sudo -u tester ssh-keygen -q -t ed25519 -N '' -f /home/tester/.ssh/id_ed25519
sudo -u tester cp /home/tester/.ssh/id_ed25519.pub /home/tester/.ssh/authorized_keys
docker run -d --name gate alpine:latest nc -lk -p 22 -e nc "$(docker network inspect -f "{{(index .IPAM.Config 0).Gateway}}" bridge)" 22 >/dev/null
gate=$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' gate)
# As seen from the window, there is no daemon on this computer.
export NETFENCE_SOCKET=/nowhere
