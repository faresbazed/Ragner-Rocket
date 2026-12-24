# Ragnar-Rocket

Ragnar-Rocket is a Windows-friendly local SOCKS5 connection distributor for Ragnar tunnel clients. It sends each newly opened TCP connection through the next available local SOCKS5 session endpoint. This lets parallel application connections use multiple independently running Xray, SSH, SlowDNS or Slipstream tunnel sessions.

## Current build

The current release is a small portable executable with no installer. It exposes a local SOCKS5 proxy and takes session endpoints from a JSON file. It does not yet launch or bundle Xray, dnstt, Slipstream, or SSH engines; run those clients separately and point each at a distinct local port.

```powershell
.\ragnar-rocket.exe init
# Edit ragnar-rocket.json to list local SOCKS endpoints
.\ragnar-rocket.exe -config ragnar-rocket.json -listen 127.0.0.1:1080
```

Configure Windows applications to use SOCKS5 at `127.0.0.1:1080`. The distributor assigns each new TCP connection round-robin to one endpoint and fails over to another endpoint when a selected endpoint is unavailable. UDP ASSOCIATE and SOCKS authentication are not supported.

## Protocols and limits

Xray links (VLESS, VMess, Trojan, Shadowsocks), direct SSH, TLS/SSL and SSH-over-WebSocket/payload are provided by their corresponding tunnel engines. SlowDNS and Slipstream must each be started as their own local tunnel client; Xray can be chained over either by using the tunnel's local TCP/SSH or SOCKS endpoint as its outbound transport. Slipstream Windows engine availability depends on upstream builds.

Multiple sessions can aggregate traffic from separate TCP connections, such as a browser opening parallel connections. A single TCP connection stays on one session. Combining one TCP flow across sessions requires a bonding protocol at both client and server, and the Ragnar panel servers do not currently implement that protocol.

## Build

```powershell
go build -trimpath -ldflags="-s -w" -o ragnar-rocket.exe ./cmd/ragnar-rocket
```
