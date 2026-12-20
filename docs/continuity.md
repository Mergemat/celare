# Continuity for macOS

Celare manages the system routes, DNS and recovery. Continuity runs as the
device owner and connects to the gateway. Pairing tests the connection
without switching your active VPN.

## Connect to Flow/2

Flow needs the experimental `flow` builds of both [Continuity](https://github.com/Mergemat/continuity/tree/flow) and Celare. The existing setup wizard pairs a different gateway. Use a separate device directory and a TCP port for Flow. The `flow=1` option enables Flow. The installed core and gateway must both speak Flow/2. Existing Flow links work after both binaries are updated.

1. Follow the [gateway instructions](https://github.com/Mergemat/continuity/blob/flow/README.md) and verify the pairing with `continuity check`.
2. On the Mac, install the Flow core from the Continuity build. Keep the other core in place for other profiles.

   ```sh
   sudo install -o root -g wheel -m 755 dist/flow/continuity-core /Library/PrivilegedHelperTools/continuity-flow-core
   ```

3. Store `device.key`, `device.pem`, and `gateway.pem` in `~/.config/celare/continuity/laptop/`. Use mode 0700 for that directory and 0600 for the files. Update the app and service together before adding a profile.
4. Replace the example IP and port, then save and check the profile.

   ```sh
   celare nodes add 'continuity://laptop@203.0.113.8:8444?flow=1&udp=1#Home%20Flow'
   celare nodes test "Home Flow"
   ```

Adding and testing leave the current VPN selected. Click **Home Flow** to connect with your existing rules. Add `&ports=1` before the fragment only when the gateway grants additional destination ports. Celare always owns routing and DNS for Flow/2, even with no rules configured. With `udp=1`, add `"datagrams": true` to the gateway’s top-level JSON and allow UDP on the same port as TCP to let HTTP/3 traffic bypass TCP stalls. Flow checks that path automatically. If UDP is unavailable, packets use the shared HTTP/2 connection. No new profile is needed.

## Pair with a VPS

In Celare 0.4.1 or later, select **+ → Set up Continuity** or open the **…** menu.
Enter a VPS IP or a configured SSH alias, name the profile and click **Pair VPS**.
Pairing needs Homebrew or Continuity 0.2.2+. The Linux VPS needs a root SSH login,
systemd 247+, Python 3.8+ and inbound TCP and UDP on port 8443.

The pairing window uses a known SSH host and key. If you need to verify the host
key or type a password, choose **Continue in Terminal**. macOS handles administrator
approval for the packet core. The app never asks you to paste an SSH password or
copy a private key. The final HTTPS test leaves your current tunnel in place.

Click anywhere on **Advanced** to change access, routing or the gateway port.
**Web only** grants TCP 80/443 and UDP 443. Choose **All public ports** for other apps.

**Second IP** is optional. For a new gateway with a public IPv4 and IPv6,
enter one IP in the VPS field and the other under Advanced. Continuity 0.2.4
or later verifies both addresses on the server, then pairs both on the
same port. Allow TCP and UDP on both addresses. One profile can keep
working when a network loses a route to one family. Setup never adds a
second IP to an existing gateway or replaces its credentials.

When switching to a Continuity profile with shared routing rules, Celare 0.4.3
keeps your current VPN up while it authenticates the gateway. If the gateway
cannot be reached, your current VPN stays connected. Full tunnel and profiles
that proxy everything without rules still need to open a new tunnel first.

To compare downloads without switching, right-click another profile and
choose **Test Download via Cloudflare → Compare with Current (6 MB)** in
Celare 0.4.7. Each profile makes three requests through a private engine.
The test contacts both gateways directly, outside the active VPN. Only
the test downloads use those engines. Compare how many finished before
looking at the median rate. **Cancel** stops the comparison.
Hover over a result to see how much data arrived before a download stopped.

Clicking a profile switches immediately and can interrupt open connections.
For a timed switch, right-click a profile that uses your rules, choose
**Switch for 1 Minute…** and confirm. In 0.4.5 this action was called
**Try for 1 Minute**. A failed HTTPS check triggers rollback. If it passes,
choose **Keep** or **Revert**. Closing the menu leaves the timer running.
When time runs out, Celare tries to restore your previous connection.
If it cannot reconnect, it disconnects and leaves the trial unsaved.
Check your connection before sending traffic.

If you’re leaving a Continuity profile, its certificates need to stay valid
through the trial. Celare checks them before switching and again when
the timer starts. You can still switch normally from an expiring profile.

In Terminal, replace `Home` with the active profile name.

```sh
celare connect --try-from="Home" --probe https://www.gstatic.com/generate_204 -- "My VPS"
```

Use `celare confirm ID` or `celare revert ID` with the returned ID.
If the original profile is no longer active or the target skips global rules,
Celare cancels the trial before changing the tunnel. Older versions can use
`celare connect --confirm 60s -- "My VPS"` without these extra checks.

A profile change can interrupt open connections and briefly expose traffic
to the ordinary network. There is no kill switch.

The menu and `celare nodes list` warn during the last seven days of a pairing.
Celare checks local certificates before closing a working VPN. Renew the
certificates on both machines. Retrying setup reuses the existing pair.

## Use one connection

With Celare 0.4.8+ and Continuity 0.2.9+ on the Mac and VPS, right-click
a saved Continuity profile and select **Transport → Session · One connection**.
Celare checks the gateway before saving. Your current connection, routing rules
and DNS stay in place. Connect again to use the new transport. Select
**Exchange · Automatic** to restore the previous mode.

```sh
celare nodes transport "My VPS" session --check
celare nodes transport "My VPS" session
celare nodes transport "My VPS" exchange
```

Session uses a single authenticated TLS 1.3 connection for proxied TCP, UDP and
tunneled DNS. It can recover brief interruptions. Packet loss can delay all
flows. Exchange supports live network changes. Both expose the gateway address,
timing and traffic volume to the network. See the [Session guide](https://github.com/Mergemat/continuity/blob/main/SESSION.md).

A manual link selects this mode with `session=1`. It cannot use `queue`,
`repair` or `retry`. The existing UDP delivery setting is preserved for Exchange.

## Existing routing settings

**Your rules apply by default.** Keep **My rules** selected. Celare
matches the same ordered domain, IP, GeoIP, GeoSite, port and network rules
as on your other profiles. A block stops traffic locally. Direct connections
use your network. Only proxy connections go to the Continuity gateway.

Celare uses its Xray routing engine for shared rules or a direct or block
default. Sniffed names can select a rule while the original IP stays the
destination. The routing process hands each proxy flow to Continuity through
a private socket pair. It never opens a local proxy port. A rejected proxy
flow fails without a direct retry. With a proxy default and no rules, the
core handles the packet device directly.

For example, put a domain block above a direct IP range to block that
name even inside the range. Celare treats a final dot in a DNS name as
optional for explicit `full:` and `domain:` rules. GeoSite lists and
patterns keep their own matching behavior. A rule can only match a name
the app exposes.
To check the order offline, supply the IP the app dialed and the name it sent.

    celare rules explain 203.0.113.9 --domain example.org --node "My VPS"

Global DNS and custom proxy resolvers need a public IP over HTTPS, such as
`https://1.1.1.1/dns-query`. A direct rule can use a local resolver. Its
DNS traffic leaves through your own network. A custom resolver is exclusive
for its matching names. If it fails, the lookup fails. Unmatched names
keep the global resolver fallback order. The isolated gateway test
measures proxy connectivity independently of direct routes and blocks.

**Full tunnel** skips all global rules, including blocks, for this
profile only. DNS then goes to 1.1.1.1 over HTTPS through the tunnel.
Existing full-tunnel profiles retain this choice. If pairing reports a routing
mismatch, review the saved choice before retrying. The app checks the mode again
after reloading the profile.

The equivalent CLI for a new profile with separate routing is

```sh
brew install mergemat/tap/continuity
continuity setup root@YOUR_VPS --all-ports --full-tunnel
```

For a manually paired device, use `celare nodes add --full-tunnel 'continuity://…'`.
Celare stores the choice locally as `full_tunnel = true` in that node. Links and
subscriptions cannot turn it on. Automatic fastest-node selection skips these
profiles, but a previously selected one can reconnect. See the
[setup guide](https://github.com/Mergemat/continuity/blob/main/INSTALL.md) for retries.

## What is supported

By default the core forwards public TCP connections on ports 80 and 443.
UDP on 443 is opt-in and requires a gateway grant.
Use `ports=1` to request additional destination ports for this device.
For example, a gateway policy with `"web":true`, `"udp":true`,
`"tcp_ports":"22,8443"` and `"udp_ports":"3478-3481"` accepts
`continuity://laptop@192.0.2.10:443?udp=1&ports=1#Lab`.
The link selects the device grant. Only the gateway can expand it.
The UDP list also needs `udp=1`. If the gateway supplies no additional
ports or changes the lists during startup, the connection fails.
Port 53 stays reserved for tunnel DNS. ICMP is unsupported.

UDP reply repair is off by default. Use `?udp=1&repair=1` on a profile
to request it with an updated core. A compatible gateway can send one
extra parity datagram per six replies to recover one lost reply. If the
gateway does not negotiate repair, UDP continues normally.

For selective retries, use `?udp=1&retry=1` with a matching core and
gateway. Each side can request a missing datagram once while later
datagrams continue through. Repeats can arrive out of order or too late
to be useful. The cache and repeat budget are bounded, and feedback can
also be lost.

For an experimental reliability comparison, use `?udp=1&stream=1` on a
single profile. Each association carries framed UDP over an authenticated
HTTP/3 stream or, if needed, a pinned HTTP/2 POST. The client makes at
most two attempts in sequence. Both transports require explicit gateway
support and enforce the same destination policy. If neither works, the
connection fails without falling back to ordinary datagrams.

Retransmission can delay later datagrams on that flow. UDP beyond the
gateway remains best effort. Use matching core and gateway versions.
Choose at most one of `repair=1`, `retry=1` or
`stream=1`. Each requires `udp=1`. Use `udp=1` alone for ordinary datagrams.

The host can still send traffic outside utun through other routes. This integration has no kill switch.

## Manual setup

The [Continuity release](https://github.com/Mergemat/continuity/releases/latest)
provides the macOS core and the Linux gateway separately. See the
[manual installation guide](https://github.com/Mergemat/continuity/blob/main/MANUAL.md)
for archive verification, server setup and certificate exchange. A bare
`continuity keygen` command with an identity prefix defaults to seven days.
The pairing wizard and the manual example use 90 days. Plan renewal on both ends.

Run `celare version` and `celare service status` before importing the new
profile. If the service is missing or outdated, use the app's Update
button or `celare service install`. Replacing the service can interrupt
an active tunnel. Keep a recovery path available.

For a new configuration, `celare config init` keeps the local direct rule.
Use `celare config init --continuity` only for a new configuration without
split rules. Both commands refuse to overwrite existing settings.

## Recovery and privacy

Opening the menu can refresh a stale measurement of the active profile.
Before contacting any server, the CLI compares the loaded profile and rules
with the running session over the local socket. This also catches a replaced
subscription entry with the same name. If the session is changing, the
service is older or the match fails, the menu keeps its previous result.
The comparison is a snapshot. DNS and external key files can still change.

Use `celare nodes test --active-only -- NAME` for the same check. It returns
an empty results list when skipped. Importing a subscription contacts its provider. The app does not probe the servers
in that subscription on import. Use the gauge to measure every saved server.
These measurements reach each server through your ordinary network.

If the engine exits, Celare shows **Reconnecting** and retries the saved
connection. Disconnecting cancels the retries. The delay grows to one minute.
If a local route to a Continuity gateway disappears, Celare can retry early
when it returns. A brief outage between checks can go unnoticed.

### Changing networks

With the Flow/2 core that reports `continuity-ready-v2`, Celare can check a
new Wi-Fi, hotspot or Ethernet path while the old one still serves apps.
It verifies the route, the paired gateway and its permissions before
moving new traffic. Your rules and DNS settings stay in place. Existing
Flow connections close when the change succeeds, so an app may need to
retry a download. A failed check leaves the previous path selected.

For Exchange, keep the same profile selected. With Celare 0.4.4 and Continuity core
0.2.6, paired profiles with ordered UDP can move between Wi-Fi, Ethernet
and a hotspot while the tunnel stays open. Celare checks the new route,
the pinned gateway and its port permissions before moving traffic.
Your rules and DNS settings stay in effect. Active downloads can resume
through the same gateway. Apps that connect directly may have to reconnect.

- **Network change failed** means the new path did not pass the check.
  Celare keeps the old path and retries. An IPv6-only profile still needs
  a network with IPv6.
- **Reconnect needed** means Celare could not confirm which path is active.
  Check your network, then disconnect and reconnect when it is safe.

Older cores and profiles that lack this support may restart the tunnel.
Traffic can use the ordinary network during a restart. Celare has no
kill switch.

Before reporting a successful connection, Celare checks the tunnel interface,
both halves of the IPv4 and IPv6 routing tables and its temporary DNS entry.
If verification fails, Celare undoes the change and tries to restore the
previous session. During use the check runs every five seconds. Two matching failures
show a warning in the menu and in `celare status`. The session stays available
for Disconnect. In JSON, `state` describes the session and
`system.captureWarning` reports the problem. The checks send no traffic.
They cannot tell which route or resolver every app uses. There is no kill switch.

If a problem clears, look under **More → Recent Issues** or run
`celare status --history`. The service keeps up to eight local warning and
recovery events from the last hour across all profiles. It forgets them on
restart. **Copy Times and Events** includes UTC timestamps and fixed messages
only. **Network route unavailable** means two checks found no usable local
default route for the VPN server. **Network route restored** means the route
returned while the tunnel stayed up. A restart means the tunnel started
again. Neither event verifies internet access. The history adds no network
requests or log files.

A trial checks these settings again before **Keep** and on both sides of a
`--probe` request. The probe follows the Mac's routes and DNS settings
after the change. Your rules can send it directly or block it.
Use a final URL that responds without a redirect. An HTTP
response verifies reachability for custom URLs, including a response like 401.
The built-in check requires HTTP 204. Both the menu and `celare nodes test`
allow ten seconds for a fresh request, including handshake time. The number
in the menu measures time to response headers through a new connection.
It includes the destination's response time. The check cannot verify the
content or exit IP. A failed verification rolls back a probe or
leaves the trial timer running. The history keeps the URL origin only.
A failed custom check never triggers a second probe to the built-in URL.

A **No IPv6** or **No IPv4** test result means macOS lacked a default route
for that address family outside Celare. **No route** means neither family had
one. A timeout alone cannot identify the cause. For hostnames with both A
and AAAA records, Celare can use whichever family has a route. A paired
gateway with one pinned IP still needs a route for that IP.

## Update an existing Mac

Run `celare status` first. **Keep** or **Revert** any trial before updating.
A service restart ends the rollback timer. It tries to restore the last
committed profile by name using the current saved rules and DNS. While
connected, review `celare apply --dry-run` for unintended policy changes. If the
profile is missing or the saved settings are wrong, fix that first.

With Homebrew and Continuity 0.2.3 or later, stage the protected Mac core
as your regular user. The active session keeps its existing core.

```sh
brew upgrade mergemat/tap/continuity && continuity core update && continuity core status
```

Check that the installed core matches this release. Stop if verification fails. No VPS update
or new pairing is needed. If only the core changed, Celare will use it on
the next connection.

Upgrade Celare when an interruption is safe and you have another way
online. Traffic can leave the VPN while the service restarts.

```sh
brew upgrade --cask mergemat/tap/celare
celare status
```

The cask attempts to update the service. If it is still outdated or
unavailable, use the app's **Update** or **Install background service**
button, or run `celare service install`. Administrator approval can be
requested separately for the core and service. Check `celare status` again
and verify the intended profile, routing mode and apps before resuming work.
Timed rollback applies to tunnel changes only. It cannot undo an installation.

## Local setup

An administrator installs the verified macOS executable at
`/Library/PrivilegedHelperTools/continuity-core` with owner root and mode
0755. The daemon rejects symlinks and requires the executable and its
parent directories to be root-owned with no group or other write access.
The core is distributed separately. A node link cannot install it or
specify another binary.

The gateway needs a web-enabled device entry and support for the
authenticated packet readiness check. Generate a different device
identity for each installation. Exchange only public certificates.
In the configuration directory (normally `~/.config/celare`), create
`continuity/laptop/` accessible only by the account running the client.
Use mode 0700 for this directory and keep its files under the same account.
Use regular files, keep the key private and avoid symbolic or hard links.
Celare checks ownership, permissions and both certificate dates before opening
the device or starting an isolated test. Managed pairings last 90 days.
Re-running setup does not renew them.

| File | Contents |
| --- | --- |
| `device.key` | Private device key, mode 0600 |
| `device.pem` | Device certificate authorized at the gateway |
| `gateway.pem` | Gateway certificate with the configured IP addresses |

Replace the documentation addresses in the example. Paste a manual link
into the menu or use the CLI. Subscriptions cannot reference a local
identity.

```sh
celare nodes add 'continuity://laptop@192.0.2.10:443?alt=%5B2001:db8::10%5D:443&udp=1#Lab'
celare nodes test Lab --json
```

Confirm `data.results[0].ok` is true. The CLI can successfully report
a failed probe. With a working recovery path, try a provisional change.

```sh
celare connect Lab --confirm 60s --probe https://www.gstatic.com/generate_204
```

After checking the connection, run `celare confirm <id>` with the
returned ID. Use `celare revert <id>` or let the deadline expire to
roll back.

The device name is 1–48 letters, digits, underscores or hyphens and
starts with a letter or digit. Optional `alt` specifies another address
family on the same gateway. With an updated core, UDP handshakes
start 100 ms apart if the first address is silent. New flows prefer
the last successful attachment. Upgrade the gateway as well to keep
a single session slot when an opening response is lost. Optional `queue=1`
enables combined opens on warm TCP/443 paths.

For downloads, use `celare nodes bench` with a node name, an HTTPS URL
(`--url`) and the expected size (`--bytes`). Run both checks as the device
owner. They use an isolated packet simulator without changing the system
network. Throughput includes the simulator. HTTP timing starts after
engine initialization.

On connect, the daemon requires a gateway grant before and after changing
routes. It also uses the existing traffic verification and rollback
mechanisms. The grant alone does not establish end-to-end reachability.
Keep a separate recovery path during live validation.

## After a slowdown or reconnect

Open **More (…) → Continuity History** in the macOS menu or run
`celare status`, even after disconnecting. The submenu appears when the
daemon supplies a readable summary. It shows failures, stalls and recovery
counts from the existing status response without starting a new probe.
For the detailed summary, run `celare status --json` and look under
`data.system.continuity`.

**Check the last report time first.** The daemon combines up to 256
completed flow reports from the last ten minutes across all Continuity
profiles and reconnects. `firstReport` and `lastReport` record when the
daemon received the reports. A long-lived UDP association may cover
traffic from before that window. Its counters appear only when it ends.
An abrupt core exit can prevent a final report. Isolated node tests and
benchmarks do not contribute to this history.

History survives a core restart and clears when the daemon exits. It
contains only counters, flags and timestamps held in memory. The daemon
discards raw core errors and other stderr. The history excludes packet
contents, names, addresses and credentials. Other parts of the status
response can identify the selected node or network interfaces.

**Partial history** in the menu or **partial sample** on the CLI
(`incomplete: true`) means a recent report was overwritten, a line
exceeded 4,096 bytes or the decoder queue filled. Even without this
warning, active flows, missing reports and malformed records can leave
gaps. Older versions may omit the summary or individual fields.

### Checking for UDP congestion

Under `data.system.continuity.udp`, compare `established` with `attempts`
to see how many associations opened. `stalls` and `resumes` count events
across these flows. `maxSetupMs` measures the longest setup, while
`maxDurationMs` covers the longest flow lifetime. Neither tells you the
current round-trip time.

| UDP field | What it measures |
| --- | --- |
| `maxQueueWaitMs` | Greatest age of an outbound datagram when the core successfully read it from the local gVisor receive queue. |
| `maxSendWaitMs` | Longest time the core spent inside a transport send call. |
| `maxQUICSmoothedRTTMs` | Highest sampled smoothed round-trip time on a pooled HTTP/3 connection to the gateway. |
| `slowSends` | Number of transport sends that took at least 100 ms. |
| `ingressDropped` | Datagrams rejected because the local receive buffer overflowed. |
| `ingressPending` | Datagrams the buffer accepted but the core had yet to read at flow shutdown. |

The menu and CLI show timing details when either wait reaches 100 ms,
smoothed QUIC RTT reaches 500 ms, a send is slow or either ingress count
is positive. These include both waits and any available RTT sample.
JSON omits zero values for these six fields but includes smaller nonzero
timings. `localDrops` is a separate counter and excludes both ingress
counts.

The core samples QUIC RTT during routine activity checks while the UDP
association uses HTTP/3. This adds no probe traffic. HTTP/2-only flows
contribute no samples. High RTT with short local waits can point to delay
on the shared connection to the gateway. This measurement excludes the
path beyond the gateway and cannot time an individual datagram.

A long queue wait with short sends suggests the client fell behind
reading a burst. Buffer drops confirm local overflow. A high send wait
with repeated slow sends suggests the transport was slow to accept more
data, which can also let the queue build up. Unread packets at shutdown
alone can reflect a flow closing during a burst. Compare a lighter workload
after the previous reports expire to see whether the pattern recurs.
The timing maxima may come from different packets or profiles. Do not
add them to estimate end-to-end delay.

### Delivery and recovery

UDP `sent` and `received` count independent directions. Their difference
cannot measure loss. `streamFlows` counts associations using ordered
delivery. Of these, `streamH2Flows` counts each association that used
HTTP/2 at least once, even if it also used HTTP/3.

`repairFlows` counts associations using reply repair. `recovered` counts
reconstructed replies.
`unpairedFragments` counts received halves that never formed a pair,
including cases where repair recovered the reply. `parityReceived` counts
parity frames. `repairBytesReceived` includes those frames and the extra
headers on protected replies. It excludes transport overhead and frames
that never reached the decoder.

For selective retries, `retryFlows` counts associations using this mode.
`retrySent` counts repeated outbound datagrams. `retryRequested` counts
individual missing replies requested, and `retryReceived` counts the first
usable repeats of those replies. Reordering alone can trigger a request.
`retryExtraBytes` counts outbound overhead before QUIC, including extra
headers, control messages and repeated datagrams. Zero retry counters
are omitted from JSON.

In the `tcp` object, `failed` counts failed flows. `retries` includes
retries on the same path (`samePathRetries`). The `lastH2` and `lastH3`
counts group flows by their last reported HTTP transport. Missing or
unrecognized paths contribute to neither count. The maximum read, write
and queue waits are in milliseconds.

**Parallel reads** (`frameHedges`) count extra requests for data while
the original read is still open. Continuity can try one when a frame
stalls, a heartbeat is late or delivery slows. `hedgeWins` counts how
often the extra read took over. It can use the same HTTP transport.
A read can take over before a retry or stall is recorded.

**Speed checks** (`speedChecks`) count attempts to compare HTTP/2 and
HTTP/3 on the same gateway. A check can end after sending a receipt for
bytes already delivered. If that receipt times out, a later slowdown
can trigger a second check. At most one check per download requests
data. `speedWins` counts checks that selected a faster transport.

These counts overlap. A speed check that requests data also counts as a
parallel read, and a speed win counts in both totals for wins. For example,
one download can report two checks, one parallel read and one win in each
category. The profile and destination connection stay the same. A win
describes that moment and the transfer can still fail later. Zero counters
are omitted. Older versions may omit these counters entirely.

## Isolated integration test

```sh
COUNT=20 sh docs/test-packet-core.sh ../continuity
CONTINUITY_PACKET_REPAIR=1 sh docs/test-packet-core.sh ../continuity
CONTINUITY_PACKET_STREAM=1 sh docs/test-packet-core.sh ../continuity
CONTINUITY_PACKET_STREAM=1 CONTINUITY_PACKET_H2=1 sh docs/test-packet-core.sh ../continuity
CONTINUITY_PACKET_RETRY=1 sh docs/test-packet-core.sh ../continuity
```

This uses the two local checkouts, synthetic addresses and loopback
fixtures. It exercises the launcher, readiness checks, TCP recovery,
default and extended ports, concurrent UDP flows, probe shutdown and
unexpected child exit. It checks the diagnostic summary after core exit
and reconnection, including UDP setup and reply counts on clean shutdown.
The second command checks repair negotiation. The third checks ordered
delivery and the fourth requires HTTP/2 on every established UDP flow.
The fifth checks selective retry negotiation and outbound overhead.
A dual-stack case keeps the IPv6 route present while the primary gateway
stays silent. It checks actual TCP and UDP delivery through the IPv4
backup. Route and DNS operations are simulated. The test does not install
binaries or validate a real privileged utun or the launchd privilege drop.
