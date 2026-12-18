# hasproxy-mcp

[![CI](https://github.com/voltYazilim/hasproxy-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/voltYazilim/hasproxy-mcp/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/hasproxy-mcp.svg)](https://www.npmjs.com/package/hasproxy-mcp)
[![MCP Compatible](https://img.shields.io/badge/MCP-stdio-38bdf8.svg)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/voltYazilim/hasproxy-mcp/blob/main/LICENSE)

**Zero-dependency Model Context Protocol (MCP) server for AI coding agents (Claude Desktop, Cursor, Windsurf, VS Code, Antigravity)** to parse/normalize proxies, generate geo-targeted & sticky credentials, build and audit antidetect browser proxy batches, look up IP/ASN geolocation, and calculate proxy bandwidth costs — with zero API key required.

---

## Quick Setup (Claude Desktop / Cursor / Windsurf / Antigravity)

Add to your MCP config (`claude_desktop_config.json`, `.cursor/mcp.json`, or `mcp_config.json`):

```json
{
  "mcpServers": {
    "hasproxy": {
      "command": "npx",
      "args": ["-y", "hasproxy-mcp"]
    }
  }
}
```

---

## Included MCP Tools

| Tool | What It Does |
| :--- | :--- |
| `parse_proxy` | Parses `host:port:user:pass`, `user:pass@host:port`, `socks5h://`, IPv6, and `@`-in-password strings into Playwright, Puppeteer, Python `requests`, cURL, antidetect, and safe masked formats. |
| `build_geo_proxy` | Generates country/state/city/ASN & sticky-session proxy credentials (generic `dash`/`plus` + HasProxy Residential `$1/GB` SOCKS5 UDP & Premium 7-day sticky presets). |
| `generate_antidetect_profiles` | Generates cryptographically unique sticky SOCKS5/HTTP proxy batches for **Octo Browser**, **Dolphin Anty**, **AdsPower**, **GoLogin**, or **Playwright**. |
| `audit_proxy_profiles` | Scans bulk proxy exports to catch duplicate sticky session IDs, accidental rotating lines missing session tokens, and country skew. |
| `lookup_ip_geo` | Live IPv4/IPv6 geolocation, ISP, and ASN lookup via [HasProxy IP Lookup](https://hasproxy.com/en/tools/ip-lookup). |
| `estimate_proxy_bandwidth` | Calculates monthly GB usage (including retry overhead) and compares `Residential ($1/GB)` vs `Premium ($3/GB)` vs `Unlimited Residential`. |

## Included MCP Resources

- `hasproxy://protocols` — Verified HasProxy gateway hosts, ports (`9000/10000/11000/12000`, `8082/1082`, `32123`), and SOCKS5 UDP matrix (WebRTC STUN / QUIC / DNS).
- `hasproxy://pricing` — Live public pricing feed from `https://hasproxy.com/pricing.json`.

---

## Related Open-Source Tools & Docs

- [HasProxy Documentation](https://hasproxy.com/en/docs) · [Protocols & SOCKS5 UDP Matrix](https://hasproxy.com/en/protocols) · [Live $1/GB Pricing](https://hasproxy.com/en/pricing)
- Free web diagnostics: [Proxy Checker](https://hasproxy.com/en/tools/proxy-checker) · [IP Lookup](https://hasproxy.com/en/tools/ip-lookup) · [Bandwidth Calculator](https://hasproxy.com/en/tools/bandwidth-calculator)
- Companion packages: [`proxy-string-kit`](https://www.npmjs.com/package/proxy-string-kit) (npm & [PyPI](https://pypi.org/project/proxy-string-kit/)) · [`antidetect-proxy-manager`](https://www.npmjs.com/package/antidetect-proxy-manager) (npm) · [`socks5-udp-checker`](https://pypi.org/project/socks5-udp-checker/) (PyPI) · [Chrome/Firefox Proxy Switcher](https://github.com/voltYazilim/hasproxy-browser-extension)

Maintained by [Volt Yazilim](https://github.com/voltYazilim) / [HasProxy](https://hasproxy.com).

## Try Online on Glama MCP Directory & Inspector

[![hasproxy-mcp MCP server](https://glama.ai/mcp/servers/voltYazilim/hasproxy-mcp/badges/card.svg)](https://glama.ai/mcp/servers/voltYazilim/hasproxy-mcp)

View the verified listing on [Glama MCP Servers](https://glama.ai/mcp/servers/voltYazilim/hasproxy-mcp) to:

- browse all 6 proxy diagnostic tools and inspect the live quality score
- test `hasproxy-mcp` directly in your browser using [Glama MCP Inspector](https://glama.ai/mcp/inspector)
