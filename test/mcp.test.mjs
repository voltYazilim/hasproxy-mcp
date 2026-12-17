import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const binPath = path.join(root, "bin", "hasproxy-mcp.mjs");

function runMcpSession(requests) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [binPath], { stdio: ["pipe", "pipe", "pipe"] });
    const responses = [];
    let buffer = "";
    let stderr = "";

    child.stdout.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      const lines = buffer.split("\n");
      buffer = lines.pop() ?? "";
      for (const line of lines) {
        if (line.trim()) responses.push(JSON.parse(line));
      }
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", reject);
    child.on("close", (code) => {
      if (code !== 0) reject(new Error(`MCP exited ${code}: ${stderr}`));
      else resolve(responses);
    });

    for (const req of requests) {
      child.stdin.write(JSON.stringify(req) + "\n");
    }
    child.stdin.end();
  });
}

test("full stdio MCP handshake, tools/list, tools/call, and resources/read", async () => {
  const responses = await runMcpSession([
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", clientInfo: { name: "test", version: "1.0" } } },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "parse_proxy", arguments: { proxy: "p1.hasproxy.com:12000:u-country-us:p@ss", default_scheme: "socks5" } } },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "build_geo_proxy", arguments: { username: "u1", password: "pw", preset: "hasproxy-residential", country: "us", state: "ny", city: "newyorkcity", sticky_minutes: 30, session: "s01" } } },
    { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "generate_antidetect_profiles", arguments: { username: "u1", password: "pw", countries: ["us", "de"], count: 4 } } },
    { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "audit_proxy_profiles", arguments: { lines: "socks5://p1.hasproxy.com:12000:u-country-us-session-dup:p\nsocks5://p1.hasproxy.com:12000:u-country-de-session-dup:p" } } },
    { jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "estimate_proxy_bandwidth", arguments: { requests_per_day: 10000, avg_response_kb: 200, retry_overhead_pct: 20 } } },
    { jsonrpc: "2.0", id: 8, method: "resources/read", params: { uri: "hasproxy://protocols" } },
  ]);

  assert.equal(responses.length, 8);
  assert.equal(responses[0].result.serverInfo.name, "hasproxy-mcp");
  assert.equal(responses[1].result.tools.length, 6);

  const parsed = JSON.parse(responses[2].result.content[0].text);
  assert.equal(parsed.formats.playwright.server, "socks5://p1.hasproxy.com:12000");
  assert.equal(parsed.masked_url, "socks5://u-country-us:****@p1.hasproxy.com:12000");

  const geo = JSON.parse(responses[3].result.content[0].text);
  assert.equal(geo.port, 12000);
  assert.match(geo.formats.antidetect, /u1-type-residential-country-us-state-ny-city-newyorkcity-lifetime-30-session-s01/);

  const profiles = JSON.parse(responses[4].result.content[0].text);
  assert.equal(profiles.count, 4);

  const audit = JSON.parse(responses[5].result.content[0].text);
  assert.equal(audit.healthy, false);
  assert.equal(audit.duplicate_sessions.length, 1);

  const est = JSON.parse(responses[6].result.content[0].text);
  assert.ok(est.estimated_monthly_gb > 50);
  assert.ok(est.cost_comparison_usd.hasproxy_residential_with_5pct_crypto_bonus < est.cost_comparison_usd.hasproxy_residential_flat);

  const proto = JSON.parse(responses[7].result.contents[0].text);
  assert.equal(proto.networks.length, 3);
});
