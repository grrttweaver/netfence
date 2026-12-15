# Netfence

A desktop app for deciding what Docker containers and applications may talk to: on this computer or on servers. The
window runs on Linux, macOS and Windows. What it can fence in on the computer itself differs:

| | Containers | Applications |
| --- | --- | --- |
| Linux | Docker Engine | yes |
| macOS | Docker Desktop | [not yet](#applications-on-macos) |
| Windows | Docker Engine inside WSL | Linux ones, inside WSL |

Everything is on a map. Containers, applications and destinations are nodes, and a wire from one to another means
"this may talk to that".

- **Draw a wire** from the dot on a node's right edge. Drop it on a node, or on empty space to search or type a domain or address.
- **The first wire fences a container in**: from then on it only reaches what it is wired to. Containers without any
  rules are never touched.
- **Nothing happens until you press Apply**, which makes all changes in one step or none of them.
- **Click a node** for its other settings and what was recently blocked; **Allow** there draws the missing wire.
- **Shared policies** are rule sets for several nodes. Editing a node that uses one gives that node its own copy.
- **Applications** are started by Netfence in a network namespace of their own, behind a fence.

## VPNs

There are two kinds, and both are nodes like any other.

**WireGuard tunnels** belong to Netfence. Drag *WireGuard tunnel* onto the map and paste a provider's `.conf` file, or
drop the file on the window. What you wire to the tunnel goes through it, and everything else stays as it was.

- Several containers and applications can share one tunnel. The private key never enters a container and is never shown again.
- If the tunnel fails, its traffic is blocked instead of leaving directly.
- If the file names a DNS server, names are looked up there. Without one your usual server sees them, and the app says so.
- Commands in the file, such as `PostUp`, are never run.

**VPNs that already run on this computer**, such as NetBird, Tailscale or a `wg-quick` interface, are found by
themselves. Drag *VPN* onto the map to pick a whole network or, with NetBird, a single device by name. Netfence only
decides who may use them and never changes them.

## Network adapters

The machine's physical adapters are on the map as well, as soon as they are connected to something. Click one for its
addresses, gateway, speed and traffic, and for whether connections to the internet leave there or go into a VPN first. Netfence
only shows them: they take no wires, and nothing about them is changed. Bridges, Docker's networks and other virtual
interfaces are left out.

## The machine's own firewall

A Linux machine often has firewall rules already: from UFW, firewalld, Docker, fail2ban, or written by hand for iptables or
nftables. Netfence shows the ones that are loaded right now, on this computer and on servers. It never changes them.

- **The Firewall page** lists every rule in plain words and in the order it is tried, with the program that set it up and
  how often it was used. Click one to see it the way its own tool prints it. Rules that every firewall needs are hidden
  until you ask for them.
- **The Firewall button under the map** adds dotted wires: who may connect to the machine, where it may connect to, and
  which ports lead to a container. Click one for its rules. Whatever a wire cannot express is counted next to the button.

**Ports that Docker publishes go around UFW's rules for incoming connections.** On the map they are wires of their own that lead
past *This machine*.

A check that Netfence does not know is shown in the words of the tool, so a rule never looks broader than it is. The
contents of named sets, such as long block lists, are not shown.

## Servers

The menu at the top switches between this computer and other machines. Each has its own map, and changes you have
planned on one stay there while you look at another.

1. Install Netfence on the server as described under [Run it](#run-it). It needs no desktop.
2. Make sure `ssh you@server` logs in with a key, without asking for a password. The user has to be in the `netfence` group.
3. Pick *Add a server* in the menu and enter the address, or a name from `~/.ssh/config`.

**A change on a server has to be confirmed.** It takes effect at once, but unless you press *Keep changes* within 30
seconds the server goes back to how it was. So if a wire cuts off your own way in, such as a VPN or proxy in a
container, wait and you are back. The server does this itself, even if the connection is gone, the daemon restarts or
the machine reboots. An undone change stays on your map as a plan.

Only SSH is used: the window runs `netfence relay` on the server, which passes requests on to the daemon there and
opens no port. To limit a key to this, put `restrict,command="netfence relay"` in front of it in the server's
`authorized_keys`.

## Windows

`Netfence.exe` is the same window as a Windows program. It manages Linux: your WSL distributions, which show up in the
menu by themselves, and servers. Programs that run on Windows itself are not covered.

Build it with `./build.sh windows`, see [Build it for another platform](#build-it-for-another-platform).

Netfence has to be installed inside the distribution as described under [Run it](#run-it), without the window:

    sudo apt install nftables iproute2 wireguard-tools
    ./dev.sh build --release -p netfence
    sudo packaging/install.sh

- Applications in WSL can be started from the map, and their windows appear on the Windows desktop.
- Changes in WSL take effect without a countdown, because no rule can cut Windows off from it.
- For servers, Windows' own `ssh` is used, with the keys and `config` in `%USERPROFILE%\.ssh`, not those inside WSL.
- **All WSL distributions share one network**, so install Netfence in only one of them.
- **Containers of Docker Desktop are out of reach.** Those of a Docker Engine installed inside the distribution work.
- Windows shuts an idle distribution down, including what Netfence started there. An open window keeps it running.

The list of servers and the arrangement of the maps are in `%APPDATA%\netfence`.

## macOS

`Netfence.app` is the same window for the Mac. It manages the containers of Docker Desktop, which are *This computer* in
the menu, and servers. Applications on the Mac itself [cannot be fenced in yet](#applications-on-macos).

To manage the containers on this Mac, start Docker Desktop, then run this in the Netfence folder, without `sudo`:

    packaging/install.sh

It builds the daemon and starts it as a container called `netfence`, which comes back by itself with Docker Desktop. Run it
again to update, or with `uninstall` to remove it. Policies are kept in the Docker volume `netfence`.

- **The daemon's container is privileged** and sees all processes of Docker Desktop's virtual machine, because it has to
  enter the network of other containers.
- **This machine** on the map is the Mac, at the address that containers know as `host.docker.internal`. At its address in
  your LAN it counts as part of *Private networks*.
- Changes take effect without a countdown, because no rule can cut the window off from the daemon.
- The network adapters on the map are those of the Mac. The window reads them itself, without special rights.
- The Mac's own firewall is not shown yet. Those of servers are.
- WireGuard tunnels work. A VPN that runs on the Mac is not found by itself, but its addresses can be wired to.
- When Docker Desktop starts, containers that start along with it are unfiltered until the daemon is up.

Build it with `./build.sh mac`, unpack `Netfence-mac.zip` on the Mac and move the app to *Applications*. It needs macOS 11
or later. It is not signed with an Apple certificate, so macOS refuses to open a copy that was downloaded: allow it once under
*System Settings > Privacy & Security > Open Anyway*. macOS may also ask whether Netfence may reach devices on your
local network, which it needs for servers there.

For servers, the Mac's own `ssh` is used, with the keys and `config` in `~/.ssh`. The list of servers and the arrangement
of the maps are in `~/Library/Application Support/netfence`. On a Mac, Ctrl in the table below is Cmd.

## Reading the map

Wires are green for allow, red for block and amber if something at the other end still blocks them. Dashed means not
applied yet, dotted means the machine's own firewall, and moving dots mean traffic right now.

| Mouse and keys | |
| --- | --- |
| Wheel, or drag the background | Move around |
| Ctrl and wheel | Zoom |
| Shift and drag | Select several nodes |
| Double-click the background | Add something there |
| Delete, Ctrl+Z, Ctrl+Shift+Z | Remove, undo, redo |

## Try it

This opens the map with made-up containers. It needs no daemon and no root, and enforces nothing:

    ./dev.sh run --release -p netfence-gui -- --demo

## Run it

On a Mac, see [macOS](#macos). Otherwise you need Linux 5.8 or later with systemd, `nftables`, `iproute2`, Rust, and
Docker Engine for the container part. WireGuard tunnels also need `wireguard-tools`. NetBird is asked through its own `netbird` command.

    ./dev.sh build --release
    sudo packaging/install.sh
    # log out and back in, then
    netfence-gui

On a server without a desktop, `./dev.sh build --release -p netfence` leaves the window out.

## Build it for another platform

`build.sh` builds for every platform from any of them, in a container. It needs Docker and no Rust:

    ./build.sh windows       # dist/Netfence.exe
    ./build.sh linux         # dist/linux/netfence-gui and the daemon, dist/linux/netfence
    ./build.sh mac           # dist/Netfence-mac.zip, for Apple and Intel processors
    ./build.sh all

From PowerShell, put `wsl` in front, or use Git Bash. The Windows and Linux versions are for 64-bit Intel and AMD
processors. The Linux ones run on Ubuntu 22.04, Debian 12 and anything newer, and `packaging/install.sh` picks
them up by itself.

The Mac version is made without Apple's SDK. The linker learns what macOS offers from `packaging/mac/symbols.txt`, which may need
another line after an update of the dependencies; the linker names what is missing.

Applications also run from a terminal with `netfence run <id>`. `netfence status` lists everything.
`sudo packaging/install.sh uninstall` removes it all again except `/etc/netfence`.

## How it works

| Part | Role |
| --- | --- |
| `crates/core` | Rule model, validation and the daemon protocol. Knows nothing about Linux. |
| `crates/daemon` | `netfence`: the root daemon and command line. Turns policies into nftables rules. |
| `crates/gui` | `netfence-gui`: an egui window that runs as you and talks to the daemon over a Unix socket, or through `ssh` or `wsl.exe` (`servers.rs`). `graph.rs` holds what a wire means, `canvas.rs` draws the map. |

Rules are loaded as one nftables table **inside** each target's network namespace, replaced atomically. Docker's own
rules are not edited. Only replies pass on connection tracking alone, so tightening a policy also cuts open connections.

For applications the daemon creates a namespace, loads the rules, and only then connects it to the machine
(10.213.0.0/16, masqueraded). The program runs as you, without access to the daemon, Docker, D-Bus, other processes
or `sudo`. This needs IP forwarding, a `netfence_host` nftables table and, next to Docker, three iptables exceptions.

Each tunnel runs in a namespace of its own whose only way out is the tunnel. Targets are joined to it by a veth pair
(10.214.0.0/16) and a routing table that ends in "unreachable". On networks with Docker's own DNS, names with a dot go
to the tunnel's server and plain names such as `db` stay with Docker, which would otherwise pass questions on outside
the tunnel.

Loaded rules stay in force when the daemon stops.

A wire between two fenced nodes puts a rule on each end. Where you placed the nodes is kept in
`~/.config/netfence/map.json`, with one more such file per server and the list of them in `servers.json`. The window uses the [Inter](crates/gui/fonts/Inter-LICENSE.txt) typeface.

## Limits

- **Not a sandbox for hostile code.** Files are not protected, and a program with X11 access can type into other windows.
- **Root in a container can get around its policy** with NET_ADMIN or NET_RAW. Docker grants NET_RAW by default; drop it
  with `cap_drop: [NET_RAW]`. The app warns about both.
- **A container has a short unfiltered moment when it starts**, until the daemon reacts to Docker's event. Applications do not.
- **Docker Desktop is only supported on a Mac**, with the daemon [inside its virtual machine](#macos).
- **Containers using `network_mode: host` are not supported.** A policy there would firewall the whole machine, so it is refused.
- **Running programs cannot be moved** behind a policy. They have to be started by Netfence.
- **Tunnels carry outgoing IPv4 only.** One that takes everything blocks IPv6 to the outside for whoever uses it.
- **A container's own Docker networks stay direct** while it uses a tunnel, and containers whose name has a dot in it are
  not found by name.
- **Domain rules allow addresses, not names.** They are looked up every minute, and other sites on the same address pass too.
- **Applications are IPv4 only**, and a server inside one is reached at the address shown in the app, not `localhost`.
- **Applications on a server** can be arranged and fenced from here, but have to be started there, with `netfence run`.
- **Servers are separate.** Containers on different machines are not nodes on one map, and a wire between them needs an
  address or a VPN device.
- Members of the `netfence` group can change every policy and see the machine's firewall rules.

## Tests

    ./dev.sh test            # unit tests
    tests/run.sh             # end to end: real Docker Engine and namespaces in a disposable privileged container
    tests/run.sh gui.sh remote-steps.sh   # manages a server over SSH and locks itself out on purpose
    tests/run.sh gui.sh firewall-steps.sh # compares what is shown of UFW, Docker and nftables with what gets through
    tests/docker-desktop.sh  # on a Mac: the daemon inside the real Docker Desktop, with containers of its own
    tests/run.sh gui.sh      # draws wires with a mouse, checks that traffic follows, saves screenshots to tests/shots

## Applications on macOS

Not possible yet. On Linux an application gets a network namespace of its own, and macOS has nothing like it. Its sandbox can
close the network for a program, but only tells `localhost` apart from everything else, not one address from another. So
this needs a different backend: a filtering proxy on `localhost` that is the sandboxed program's only way out, packet filter rules
for a group that the program runs as, or a Network Extension, which requires an Apple entitlement. The GUI and
`crates/core` are meant to be shared.

## License

[MIT](LICENSE). The Inter typeface has [its own license](crates/gui/fonts/Inter-LICENSE.txt), and so do the Rust libraries
Netfence is built with.
