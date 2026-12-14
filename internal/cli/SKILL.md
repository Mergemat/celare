---
name: celare
description: Drive the celare VPN on this Mac. Use when the task touches the VPN, proxy nodes, share links (vless://, vmess://, trojan://, ss://, hysteria2://, masque://, wireguard://), subscriptions, which sites go through the proxy, or a site being blocked or unreachable.
---

# celare

celare is the Mac's VPN. Drive it only through the `celare` command; it never prompts. Add `--json` to every command: stdout is then one document, `{"ok": true, "data": ..., "next": [...]}` or `{"ok": false, "error": {"code", "message", "hint"}}`. `next` lists the usual follow-up commands; `hint` is the fix for an error. A successful result can also carry `warnings`: tell the user about each; when a command fixes one, it leads `next`.

## Two kinds of state

- **Policy**: nodes, subscriptions, rules, DNS. Plain text in `config.toml` (`celare config path`). Edit it by hand or with `celare nodes|subs|rules ...`. Editing never touches traffic.
- **Tunnel**: up or down, through which node. Changed only by `connect`, `disconnect` and `apply` (`apply` pushes edited policy to the running tunnel).

## Changing the tunnel safely

Your own connection probably runs through this tunnel. A bad change can cut you off mid-task, so make every tunnel change **provisional**:

1. `celare connect <node> --confirm 60s --probe https://www.gstatic.com/generate_204 --json`
   The daemon reverts by itself if the probe fails, or if you don't confirm within 60s.
2. Check that what you need works through the new tunnel (one real request to it).
3. `celare confirm <id> --json`, with the `id` the change returned.

`apply` takes the same flags; `disconnect` takes `--confirm` and `--dry-run`. To see a change before making it, add `--dry-run`: it returns the diff and changes nothing. If you lost contact, `celare changes --json` shows how each change ended and why.

## Common tasks

- Use `celare nodes test --json` to measure time to response headers. To compare complete downloads, run `celare nodes bench <node> [node...] --url <https-url> --bytes <exact-size> --repeat 3 --json`. Check success counts before comparing median speeds. Each node downloads the file once per round.
- Route a site through the proxy: `celare rules add proxy domain:example.com --name example --first`, then `celare apply --dry-run`, then `celare apply --confirm 60s`.
- Rules take any mix of domains (`domain:`, `full:`, `geosite:`, ...) and IPs (CIDRs, `geoip:`); a rule matches any of them. `--port` and `--network` narrow a rule, and a rule can have only those: `celare rules add block --network udp --port 443` (QUIC falls back to TCP), `celare rules add direct --port 22`.
- Domestic sites direct, everything else proxied: `celare rules add direct geosite:cn geoip:cn --dns 223.5.5.5 --name cn` (use the user's country code and a resolver there). `--dns` resolves the rule's domains with that server, asked the way the rule routes, so direct sites get addresses near the user. It also suits an internal resolver for company domains. To change or drop it, `celare rules remove cn` and add the rule again.
- Why does X go direct, or get blocked: `celare rules explain X`. It names the matching rule, and the rule whose `--dns` server looks X up, if any. It works with the tunnel down. The port is 443 unless you write `X:22`; add `--network udp` for UDP. For an IP, add `--domain <name>` with the domain the app sends (TLS SNI): unless a rule names the IP, Xray routes by that domain.
- Add a server: `celare nodes add '<share-link>'`, with the link in single quotes.
- Something is wrong: `celare doctor --json`. Each failed check carries its fix.

## Exit codes

`0` ok · `1` error · `2` usage · `3` daemon unreachable (`celare service install`; it shows the user a password dialog to approve) · `4` a change is pending (confirm or revert it first) · `5` reverted (the probe failed; the previous tunnel is back).

Credentials are redacted unless you pass `--reveal`. Leave them redacted unless the user asks to see them.
