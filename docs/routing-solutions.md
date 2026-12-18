# Routing solutions

NOTE: historically, when the client still used wg-quick, it had to be executed
before any routing adaptations - otherwise the script was quite clever and
injected its rules with higher priority. The client now provisions the TUN
device itself (NepTUN data plane), so routing adaptations simply happen after the
TUN interface exists.

## Linux potential solution 1: fwmark + ip rule

- setsocketopts marks all packets with an fwmark
- ip rule specifies routing table based on fwmark

Problem:

- requires socket level access
- incoming traffic routing

## Linux potential solution 2: iptables + ip rule

- iptables marks outgoing packets from user with fwmark
- iptables stores outgoing packets with that fwmark in lookup table
- iptables preroutes incoming packets accordingly
- ip rule specifies routing table based on uid and fwmark (not sure if needed)
- bypassed traffic needs NAT masquerading (`-j MASQUERADE`) on the WAN interface
  so the upstream gateway can route responses back (packets otherwise retain the
  VPN subnet source IP)

Problem:

- relies on iptables firewall
- works only for child process
- does not work system wide
- able to ping 10.128.0.1 from root/user
- with additional ip rule able to ping 10.128.0.1 from worker as well

## macOS potential solution: pf + route

- add pf rule to bypass all uid related traffic
- since stateful firewall incoming packets should be rerouted the same

Problem:

- does not seem to work at all
- all system traffic seems to be routet regardless of pf settings
- pf firewall not necessarily enabled on macOS by default

## Linux DNS diversion

[dns.rs](../gnosis_vpn-root/src/routing/dns.rs) picks one mechanism, in order: `Resolvectl`,
`Resolvconf`, then `StaticFile` (rewrites `/etc/resolv.conf`, backup at
`/etc/resolv.conf.gnosisvpn-backup`).

- systemd-resolved is detected by how queries resolve, never by file path: stub-only `127.0.0.53`
  nameservers, or `resolve` before `dns` in `/etc/nsswitch.conf`. resolved's uplink file hands
  glibc the upstream servers directly, so a path match would divert nothing.
- `StaticFile` runs only when no manager owns the file. An owner whose command failed returns an
  error instead of falling through; it would regenerate the file anyway.
- `Drop` is not the crash path: release builds set `panic = "abort"`.
  `dns::restore_leftover_resolv_conf()` at startup is what survives a crash or reboot.

Prior art: Mullvad (`talpid-dns/src/linux/static_resolv_conf.rs`) writes through a symlinked
`/etc/resolv.conf`; Tailscale (`net/dns/direct.go`) renames the symlink aside, and its
`manager_linux.go` detects resolved by nameservers and `nsswitch.conf` only. Read upstream source
verbatim (`gh api -H "Accept: application/vnd.github.raw" repos/<owner>/<repo>/contents/<path>`);
summarizers get "does this file contain X" wrong.

## macOS utun capture

pnet_datalink on a utun device ([classify.rs](../gnosis_vpn-root/src/traffic/classify.rs)):

- Every frame is 12 zero bytes followed by the IP packet (`tunnel_ip_layer` strips them); Linux tun
  delivers bare IP.
- The utun address is reported with prefix 0, so an "inside an attached network" filter needs a
  `prefix > 0` guard.

The second quirk showed only in a live byte dump, not in pnet's source: probe capture questions
with a throwaway example that prints frame bytes and `link.ips`.
