# dsh-lan-subnet-access

Expose the DSH Web GUI on this machine's LAN addresses while admitting only the
source networks you list.

The GUI listener binds one concrete interface address (a wildcard bind is
rejected) and its browser trust fence matches authorities, not source
addresses. This bundle therefore adds plain TCP relays: each one listens on a
local IPv4 address, closes any peer outside the configured CIDR ranges, and
otherwise forwards bytes unchanged to the listener's own origin. Host and Origin
headers are forwarded as the browser sent them. The plugin registers every
exposed authority with the running Connection service and advertises a LAN URL,
so `allow` is the only access setting you normally need to change. It can be
edited from **Settings → Remote connection → Allowed subnets**.

## How addresses are chosen

- **Listening:** with `autoListen: true` (the default), every non-loopback,
  non-link-local IPv4 address on this machine is exposed whenever `allow` is
  non-empty. No `listen` list is needed. Set `autoListen: false` with an
  explicit `listen` list to restrict the exposed interfaces.
- **Trusted hosts:** for each exposed address, the plugin adds
  `address:port` to Connection's `trustedHosts` while it runs. Entries are
  removed when the address disappears or `allow` becomes empty. The static
  `trustedHosts` entries in an older bundle patch are no longer needed.
- **Advertised URL:** while active, the plugin makes the Web runtime advertise
  `http(s)://<LAN address>:<relay port>/`. It prefers the address selected by
  the machine's default route when that address is exposed, and otherwise the
  first exposed address. The chosen URL is logged.
- **Source filter:** `allow` is the only persisted access policy. An empty list
  exposes nothing.

## Row configuration

| Field | Default | Meaning |
|---|---|---|
| `allow` | `[]` | Source ranges admitted, as IPv4 CIDR text. An empty list exposes nothing; prefix `0` is refused. Editable in **Settings → Remote connection**. |
| `autoListen` | `true` | Expose every non-loopback, non-link-local IPv4 address while `allow` is non-empty. |
| `listen` | `[]` | Explicit local IPv4 addresses, used only when `autoListen` is `false`. |
| `port` | listener port | Port served on each exposed LAN address; not the GUI port. |
| `logDenied` | `true` | Log refused sources, at most once every two seconds. |
| `maxConnections` | `128` | Concurrent connections per exposed address. |
| `upstreamHost` / `upstreamPort` | the listener origin | Forwarding target; normally left unset. |

## Usage

The bundle patch inserts the row with `autoListen: true`; it does not pin a
`listen` list, trusted hosts or a public URL. To change the admitted source
networks, open **Settings → Remote connection**, edit **Allowed subnets** (one
IPv4 address or CIDR range per line), and select **Save**. The section reads the
row's live value, validates the draft before saving, and writes an override to
the active profile. A save applies immediately without restarting the plugin:
the relays update their admission lists, listening addresses and trusted
authorities, and connections from removed ranges are closed.

A save from the settings form writes a complete config override, pinning the
row's ordinary fields. Older profile overrides may therefore still contain a
`listen` list; it is ignored while `autoListen` is true. To restrict the exposed
interfaces deliberately, set `autoListen: false` and provide `listen` in
`cordis.patch.yml`, then restart DSH or re-enable the row in Plugins.

Disabling the row or removing the bundle stops accepting at once and drops the
connections the relays still hold; the GUI itself keeps serving its own
listener.

## Limitations

- IPv4 only. IPv6 peers never match an IPv4 range.
- With `autoListen: true`, VPN, VM and other non-loopback IPv4 interfaces are
  exposed too. `allow` still filters their sources, but a broad range such as
  `192.168.0.0/16` admits clients on every matching interface. Use
  `autoListen: false` plus `listen` to expose only selected interfaces.
- The plugin updates the running Connection trusted-host list and advertises
  its URL through the running `webApp` service. These updates are in memory and
  reapplied on every start. If a future DSH version changes either service, the
  plugin logs a warning and the addresses need to be configured manually.
- The advertised URL follows the primary exposed LAN address, not necessarily
  the address the current browser used. Other exposed addresses remain directly
  reachable.
- The `DSH_WEB_URL` shell variable still resolves to the listener's own origin
  (usually loopback) because the bundle no longer pins `publicUrl`. The startup
  URL line, Settings → Remote connection and generated login links are
  rewritten to the plugin's advertised LAN URL, which the plugin also logs at
  info level.
- Plain HTTP over the network carries the session cookie and any login link
  (`?token=`) in clear text. The relay forwards TLS unchanged when the GUI
  listener itself answers HTTPS, and the advertised URL then uses `https`. The
  bundle patch still replaces the Web runtime config to disable automatic
  browser opening, so `--public-url` is not used.
- DeepSeek account sign-in uses a browser callback that DSH accepts only on a
  loopback HTTP origin (`localhost`, `127.0.0.1`, or `[::1]` with an explicit
  port). A browser opened at the LAN URL cannot complete that sign-in and is
  redirected to `127.0.0.1`. Use an SSH local port forward to the remote
  loopback listener (for example
  `ssh -L 127.0.0.1:13080:127.0.0.1:3080 user@host`) and sign in through
  `http://127.0.0.1:13080/`, or configure an API key instead. The DSH access
  login (token, QR code, or pairing) uses the advertised LAN URL and does not
  need a GUI on the remote host.
- Pairing approvals show the relay's address, `127.0.0.1`, as the applicant's
  source IP, because the relay connects to the GUI from loopback. Review
  pending requests by the device that asked for them, not by that IP.
- Trusting a non-loopback authority switches the directory picker to the
  in-app browser picker instead of the operating system dialog, because the
  deployment is treated as remote.
- Windows Firewall still decides whether another machine may reach the ports at
  all; allow inbound TCP 3080 for the DSH process (or scope it with a
  RemoteAddress rule) before remote devices connect.
