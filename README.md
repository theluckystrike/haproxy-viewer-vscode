# HAProxy Config Inspector for VS Code

Inspect `haproxy.cfg`, `*.haproxy.cfg` and `*.haproxy` load-balancer files in VS Code without running the HAProxy daemon or making network calls. Production HAProxy files mix global settings, defaults, TLS frontends, ACL matchers and multi-server backends across hundreds of lines where weak TLS settings, `verify none`, missing timeouts or open stats endpoints are easy to miss in plain text. This extension parses HAProxy configs locally in plain JavaScript with zero shell or cloud calls.

![HAProxy Config Inspector showing frontend and backend topology, ACL routing, TLS binds, server checks and static security findings](images/screenshot.png)

## What it opens

- `haproxy.cfg`, `*.haproxy.cfg` and `*.haproxy` files.
- Any open HAProxy config file via the Command Palette or Explorer context menu (Open in HAProxy Config Inspector).
- Nothing to install, no HAProxy binary required, no network or cloud calls.

## The free part

- Topology explorer: breaks down `global`, `defaults`, `frontend`, `backend`, `listen` and `userlist` sections in one filterable grid with line numbers and mode.
- ACL and routing table: lists every `acl`, `use_backend` and `default_backend` mapping so you can trace which frontend routes to which backend.
- Server health-check and TLS bind overview: surfaces bind addresses, TLS certificates, `ssl-min-ver` settings, backend server targets, ports, weights, `check` probes and `verify` flags.
- Static security findings: flags missing or weak `ssl-min-ver` (TLSv1.0 or TLSv1.1), `verify none` on backend TLS servers, missing `timeout client` or `timeout server`, exposed `stats uri` without `stats auth`, and plaintext credentials in config lines.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown HAProxy TLS, timeout and ACL audit for one file or a folder, compare two `haproxy.cfg` files in Markdown for routing, server and security changes, or export a Mermaid routing diagram plus Markdown and CSV frontend/backend inventory locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a 500-line `haproxy.cfg` as plain text hides whether a frontend routes an ACL to a backend with `verify none`, or whether `defaults` forgot `timeout client`. A local inspector puts sections, ACL routes, server health checks and static findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-haproxy-viewer/](https://vscode.zovo.one/extensions/zovo-haproxy-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
