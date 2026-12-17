import readline from "node:readline";
import {
  HASPROXY_PROTOCOLS_DOC,
  auditProxyProfilesTool,
  buildGeoProxyTool,
  estimateProxyBandwidthTool,
  generateAntidetectProfilesTool,
  lookupIpGeoTool,
  parseProxyTool,
} from "./tools.mjs";

const SERVER_INFO = {
  name: "hasproxy-mcp",
  version: "1.0.0",
};

const TOOL_DEFINITIONS = [
  {
    name: "parse_proxy",
    description:
      "Parse any HTTP(S) or SOCKS5 proxy string (host:port:user:pass, user:pass@host:port, IPv6, passwords containing @ or :) and convert to Playwright, Puppeteer, Python requests, antidetect, cURL, and masked log formats.",
    inputSchema: {
      type: "object",
      properties: {
        proxy: { type: "string", description: "Raw proxy string to parse" },
        default_scheme: {
          type: "string",
          enum: ["http", "https", "socks4", "socks5", "socks5h"],
          default: "http",
        },
      },
      required: ["proxy"],
    },
  },
  {
    name: "build_geo_proxy",
    description:
      "Build a country, state, city, ASN, and sticky-session proxy string for generic providers (dash/plus) or HasProxy Residential ($1/GB SOCKS5 UDP) and Premium Residential (7-day sticky).",
    inputSchema: {
      type: "object",
      properties: {
        username: { type: "string" },
        password: { type: "string" },
        preset: {
          type: "string",
          enum: ["hasproxy-residential", "hasproxy-premium", "dash", "plus"],
          default: "hasproxy-residential",
        },
        scheme: { type: "string", enum: ["http", "https", "socks5", "socks5h"], default: "socks5" },
        host: { type: "string" },
        port: { type: "integer" },
        country: { type: "string", description: "2-letter ISO country code, e.g. us, de, gb, tr" },
        state: { type: "string", description: "Optional state/region slug, e.g. ca, ny" },
        city: { type: "string", description: "Optional city slug, e.g. losangeles, london" },
        asn: { type: "string", description: "Optional ASN number, e.g. 7922" },
        session: { type: "string", description: "Optional explicit sticky session ID" },
        sticky_minutes: { type: "integer", description: "Sticky duration in minutes (up to 1440 Residential / 10080 Premium)" },
      },
      required: ["username", "password"],
    },
  },
  {
    name: "generate_antidetect_profiles",
    description:
      "Generate cryptographically unique sticky SOCKS5/HTTP proxy lines formatted for Octo Browser, Dolphin Anty, AdsPower, GoLogin, or Playwright.",
    inputSchema: {
      type: "object",
      properties: {
        username: { type: "string" },
        password: { type: "string" },
        countries: {
          type: "array",
          items: { type: "string" },
          default: ["us", "gb", "de"],
        },
        state: { type: "string" },
        city: { type: "string" },
        count: { type: "integer", default: 5, minimum: 1, maximum: 200 },
        protocol: { type: "string", enum: ["socks5", "http"], default: "socks5" },
        sticky_minutes: { type: "integer", default: 1440 },
        preset: { type: "string", enum: ["hasproxy-residential", "hasproxy-premium"], default: "hasproxy-residential" },
        format: { type: "string", enum: ["dolphin", "octo", "adspower", "gologin", "uri", "playwright"], default: "dolphin" },
      },
      required: ["username", "password"],
    },
  },
  {
    name: "audit_proxy_profiles",
    description:
      "Audit an antidetect browser proxy export to detect duplicate sticky session IDs, accidental rotating lines missing session tokens, and country distribution.",
    inputSchema: {
      type: "object",
      properties: {
        lines: {
          oneOf: [{ type: "string" }, { type: "array", items: { type: "string" } }],
          description: "Newline-separated proxy export or array of proxy lines",
        },
      },
      required: ["lines"],
    },
  },
  {
    name: "lookup_ip_geo",
    description:
      "Look up live public IP geolocation, country, city, ASN, and ISP via HasProxy's free IP lookup endpoint (omit ip to inspect your current egress IP).",
    inputSchema: {
      type: "object",
      properties: {
        ip: { type: "string", description: "Public IPv4 or IPv6 address (optional)" },
      },
    },
  },
  {
    name: "estimate_proxy_bandwidth",
    description:
      "Estimate monthly proxy GB consumption and compare costs across HasProxy Residential ($1/GB flat, never expires, +5% crypto bonus), Premium Residential ($3/GB), and Unlimited Residential.",
    inputSchema: {
      type: "object",
      properties: {
        requests_per_day: { type: "number", description: "Expected requests per day" },
        avg_response_kb: { type: "number", default: 250, description: "Average response payload size in KB" },
        retry_overhead_pct: { type: "number", default: 20, description: "Retry/block headroom percentage" },
      },
      required: ["requests_per_day"],
    },
  },
];

const RESOURCE_DEFINITIONS = [
  {
    uri: "hasproxy://protocols",
    name: "HasProxy Gateways, Ports & SOCKS5 UDP Matrix",
    description: "Verified HasProxy hosts, HTTP/SOCKS5 rotating & sticky ports, and WebRTC/QUIC UDP support matrix.",
    mimeType: "application/json",
  },
  {
    uri: "hasproxy://pricing",
    name: "HasProxy Live Pricing Feed",
    description: "Live public pricing JSON from https://hasproxy.com/pricing.json.",
    mimeType: "application/json",
  },
];

export async function handleRpcMessage(msg) {
  if (!msg || typeof msg !== "object") return null;
  const { id, method, params } = msg;

  // Notifications have no id and expect no response
  if (id === undefined || id === null) {
    return null;
  }

  try {
    if (method === "initialize") {
      const requestedVersion = params?.protocolVersion || "2024-11-05";
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: requestedVersion,
          capabilities: {
            tools: {},
            resources: {},
          },
          serverInfo: SERVER_INFO,
        },
      };
    }

    if (method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (method === "tools/list") {
      return { jsonrpc: "2.0", id, result: { tools: TOOL_DEFINITIONS } };
    }

    if (method === "tools/call") {
      const name = params?.name;
      const args = params?.arguments || {};
      let output;
      switch (name) {
        case "parse_proxy":
          output = parseProxyTool(args);
          break;
        case "build_geo_proxy":
          output = buildGeoProxyTool(args);
          break;
        case "generate_antidetect_profiles":
          output = generateAntidetectProfilesTool(args);
          break;
        case "audit_proxy_profiles":
          output = auditProxyProfilesTool(args);
          break;
        case "lookup_ip_geo":
          output = await lookupIpGeoTool(args);
          break;
        case "estimate_proxy_bandwidth":
          output = estimateProxyBandwidthTool(args);
          break;
        default:
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `Unknown tool: ${name}` },
          };
      }
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
        },
      };
    }

    if (method === "resources/list") {
      return { jsonrpc: "2.0", id, result: { resources: RESOURCE_DEFINITIONS } };
    }

    if (method === "resources/read") {
      const uri = params?.uri;
      if (uri === "hasproxy://protocols") {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            contents: [
              {
                uri,
                mimeType: "application/json",
                text: JSON.stringify(HASPROXY_PROTOCOLS_DOC, null, 2),
              },
            ],
          },
        };
      }
      if (uri === "hasproxy://pricing") {
        const res = await fetch("https://hasproxy.com/pricing.json", {
          headers: { "User-Agent": "hasproxy-mcp/1.0.0" },
        });
        const text = res.ok ? await res.text() : JSON.stringify({ error: `HTTP ${res.status}`, pricing_url: "https://hasproxy.com/en/pricing" });
        return {
          jsonrpc: "2.0",
          id,
          result: { contents: [{ uri, mimeType: "application/json", text }] },
        };
      }
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown resource URI: ${uri}` },
      };
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  } catch (err) {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        isError: true,
        content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }],
      },
    };
  }
}

export function startStdioServer() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n",
      );
      return;
    }
    const resp = await handleRpcMessage(msg);
    if (resp) {
      process.stdout.write(JSON.stringify(resp) + "\n");
    }
  });
}
