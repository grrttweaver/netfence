# A throwaway Linux machine with its own Docker Engine, for the end-to-end tests and GUI screenshots.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      docker.io iptables ufw nftables iproute2 wireguard-tools openssh-server openssh-client iputils-ping dnsmasq-base python3 curl wget jq sudo procps ca-certificates \
      xvfb x11-utils xdotool xclip imagemagick libgl1 libegl1 libgl1-mesa-dri libxkbcommon0 libxkbcommon-x11-0 \
      libxcursor1 libxi6 libxrandr2 libx11-xcb1 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -mu 1000 tester 2>/dev/null || usermod -l tester -md /home/tester ubuntu
RUN useradd -mu 1001 stranger && usermod -aG docker tester && echo 'tester ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/tester
VOLUME /var/lib/docker
