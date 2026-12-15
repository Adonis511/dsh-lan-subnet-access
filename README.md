# dsh-lan-subnet-access

Expose the DSH Web GUI on this machine's LAN addresses while admitting only the
source networks you list.

The GUI listener binds one concrete interface address (a wildcard bind is
rejected) and its browser trust fence matches authorities, not source
addresses. This bundle therefore adds plain TCP relays: each one listens on a
local IPv4 address, closes any peer outside the configured CIDR ranges, and
otherwise forwards bytes unchanged to the listener's own origin. Host and Origin
headers are forwarded as the browser sent them, so the Connection row must
trust those authorities; this bundle's patch supplies them together with an
advertised LAN URL.

## Row configuration

| Field | Default | Meaning |
|---|---|---|
| `listen` | `[]` | Local IPv4 addresses to expose. Empty means every local address that already falls inside `allow`. |
| `allow` | `[]` | Source ranges admitted, as IPv4 CIDR text. An empty list exposes nothing; prefix `0` is refused. |
| `port` | listener port | Port served on each exposed address; not the GUI port. |
| `logDenied` | `true` | Log refused sources, at most once every two seconds. |
| `maxConnections` | `128` | Concurrent connections per exposed address. |
| `upstreamHost` / `upstreamPort` | the listener origin | Forwarding target; normally left unset. |

## Usage

The bundle patch already inserts the row, trusts `192.168.2.108:3080` and
`10.0.8.100:3080`, and advertises `http://192.168.2.108:3080/` for Remote
connection logins. To change the networks or addresses, edit
`cordis.patch.yml` in this directory and re-enable the row in Plugins, or edit
the row's config there.

Disabling the row or removing the bundle stops accepting at once and drops the
connections the relays still hold; the GUI itself keeps serving its own
listener.

## Limitations

- IPv4 only. IPv6 peers never match an IPv4 range.
- The advertised URL and the trusted authorities are literal addresses; a new
  DHCP lease or a different LAN address needs those entries updated.
- Plain HTTP over the network carries the session cookie and any login link
  (`?token=`) in clear text. To use TLS, set the listener's certificate **and**
  change `publicUrl` here to the `https://` address — otherwise the advertised
  login URL stays plain HTTP while the listener answers HTTPS.
- Pairing approvals show the relay's address, `127.0.0.1`, as the applicant's
  source IP, because the relay connects to the GUI from loopback. Review
  pending requests by the device that asked for them, not by that IP.
- While this bundle is installed the Connection row no longer reads
  `--trusted-host` values, the Web runtime row no longer reads
  `--public-url`, and no browser opens automatically at startup.
- Trusting a non-loopback authority switches the directory picker to the
  in-app browser picker instead of the operating system dialog, because the
  deployment is treated as remote.
- Windows Firewall still decides whether another machine may reach the ports at
  all; allow inbound TCP 3080 for the DSH process (or scope it with a
  RemoteAddress rule) before remote devices connect.
