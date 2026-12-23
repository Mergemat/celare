# Pair your VPS with Celare

Celare for Mac includes Continuity Flow. You need the Celare app and a Linux VPS with root SSH access, systemd 247 or later, and an x86-64 or ARM64 CPU. Allow inbound TCP and UDP on **8444** in your VPS and provider firewalls.

1. Open Celare in the menu bar and choose **+ → Set up Continuity**.
2. Enter the VPS IP or an SSH alias configured to sign in as root. Keep **My VPS** or choose a profile name.
3. Click **Pair VPS**. Approve the Flow helper if macOS asks. If SSH needs a password or a first-time host check, choose **Continue in Terminal**. Verify the fingerprint with your provider before accepting the host.
4. After the HTTPS test passes, select the saved profile and connect when ready.

Pairing leaves your current VPN connected. Each side creates its own private key and exchanges only its public certificate over SSH. Celare includes the matching Linux gateway, so the VPS needs no extra download.

## Update an existing gateway

Installing a new Celare leaves your VPS running. Update each gateway when a brief restart is convenient.

1. Choose **Update** in the Celare menu if the Mac background service needs it. Switch away from the VPN you want to update or disconnect.
2. Right-click its saved profile and choose **Update Gateway…**. Keep the saved IP or enter your root SSH alias.
3. Click **Update Gateway**. Approve the Mac helper if asked. Wait for the installed version and **HTTPS verified** before reconnecting.

Celare checks the service and both certificates over SSH. A current gateway needs no restart. An older managed gateway moves to Flow on the same port with the same keys, access and routing rules. Only the selected profile changes. The update does not renew certificates or change firewall rules.

If startup or the HTTPS test fails, the VPS tries to restore the previous gateway. The updated Mac helper stays installed. If SSH drops before confirmation, retry **Update Gateway** to check the result. Custom services and mismatched pairings are left untouched.

## Advanced settings

| Setting | When to change it |
| --- | --- |
| Gateway port | Choose an unused port if you already have a gateway on 8444. Allow TCP and UDP on the new port. |
| Second IP | If the VPS has both public IPv4 and IPv6, enter one IP in the main field and the other here. Both must be assigned to that VPS. |
| Access | **Web only** allows TCP 80 and 443 and UDP 443. Choose **All public ports** for other apps. Destination port 53 stays blocked. |
| Routing | **My rules** keeps your blocks, direct routes and DNS settings. **Full tunnel** bypasses all those rules, including blocks, and uses DNS over HTTPS through the gateway. |

Flow chooses the transport automatically. No transport switch is needed.

## If pairing stops

- **SSH couldn’t sign in.** Make sure the same login works in Terminal. For a custom SSH port or key, use an SSH alias.
- **The profile was saved but the test failed.** Check both firewalls and test the saved profile in Celare. A saved profile alone does not confirm the gateway works.
- **Setup was interrupted.** Retry with the same address or alias, profile name, port and access. The installer reuses the pairing and refuses to replace a different device or gateway.
- **DNS settings need attention.** Shared routing needs one public DNS-over-HTTPS resolver with a literal IP. Run `celare config check --flow` to check the settings without changing them.
- **The background service needs an update.** Choose **Update** in Celare when a brief VPN interruption is safe.

## Switching and recovery

Right-click a profile that uses your rules and choose **Switch for 1 Minute…** to try it. Choose **Keep** or **Revert**. A failed HTTPS check triggers rollback. If Celare cannot restore the original profile, it disconnects. A switch can interrupt open connections. Celare has no kill switch.

Pairings last 90 days. Celare warns during the last seven days. Before expiry, pair a replacement on a new port with a new name, test it and switch over. Retrying an existing pairing does not renew it.

Removing a profile on the Mac leaves the gateway on the VPS. Upgraded gateways keep their original service names. New gateways have a systemd service named `continuity-flow-PORT.service` and a matching directory under `/opt`. After switching away, disable the old service and close its firewall port if you no longer need it.
