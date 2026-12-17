import crypto from "node:crypto";

const ALLOWED_SCHEMES = new Set(["http", "https", "socks4", "socks5", "socks5h"]);
const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

function slug(v) {
  return String(v ?? "")
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "");
}

function genSession(len = 10) {
  const bytes = crypto.randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i++) out += ALNUM[bytes[i] % ALNUM.length];
  return out;
}

export function parseProxyTool({ proxy, default_scheme = "http" }) {
  const raw = String(proxy ?? "").trim();
  if (!raw) throw new Error("proxy is required");

  let scheme = String(default_scheme).toLowerCase().trim();
  let rest = raw;
  const hasScheme = raw.includes("://");
  if (hasScheme) {
    const [s, after] = raw.split("://", 2);
    scheme = s.toLowerCase().trim();
    rest = (after ?? "").split("/", 1)[0].trim();
  } else {
    rest = raw.split("/", 1)[0].trim();
  }
  if (!ALLOWED_SCHEMES.has(scheme)) throw new Error(`Unsupported scheme: ${scheme}`);

  let host = "";
  let port = 0;
  let username = null;
  let password = null;

  const atIdx = rest.lastIndexOf("@");
  let parsed = false;
  if (atIdx !== -1) {
    const creds = rest.slice(0, atIdx);
    const hp = rest.slice(atIdx + 1);
    const colon = hp.lastIndexOf(":");
    if (colon !== -1) {
      const h = hp.startsWith("[") && hp.includes("]:") ? hp.slice(1, hp.indexOf("]")) : hp.slice(0, colon);
      const pStr = hp.startsWith("[") && hp.includes("]:") ? hp.slice(hp.indexOf("]:") + 2) : hp.slice(colon + 1);
      if (/^\d+$/.test(pStr)) {
        host = h;
        port = Number(pStr);
        const ci = creds.indexOf(":");
        if (ci === -1) {
          username = hasScheme ? decodeURIComponent(creds) : creds;
        } else {
          username = hasScheme ? decodeURIComponent(creds.slice(0, ci)) : creds.slice(0, ci);
          password = hasScheme ? decodeURIComponent(creds.slice(ci + 1)) : creds.slice(ci + 1);
        }
        parsed = true;
      }
    }
  }

  if (!parsed) {
    if (rest.startsWith("[")) {
      const end = rest.indexOf("]");
      if (end === -1 || rest[end + 1] !== ":") throw new Error("Malformed IPv6 proxy");
      host = rest.slice(1, end);
      const tail = rest.slice(end + 2);
      const c1 = tail.indexOf(":");
      if (c1 === -1) {
        port = Number(tail);
      } else {
        port = Number(tail.slice(0, c1));
        const rem = tail.slice(c1 + 1);
        const c2 = rem.indexOf(":");
        if (c2 === -1) throw new Error("Malformed IPv6 auth proxy");
        username = rem.slice(0, c2);
        password = rem.slice(c2 + 1);
      }
    } else {
      const c1 = rest.indexOf(":");
      if (c1 === -1) throw new Error("Missing port in proxy string");
      host = rest.slice(0, c1);
      const after = rest.slice(c1 + 1);
      const c2 = after.indexOf(":");
      if (c2 === -1) {
        port = Number(after);
      } else {
        port = Number(after.slice(0, c2));
        const rem = after.slice(c2 + 1);
        const c3 = rem.indexOf(":");
        if (c3 === -1) throw new Error("Malformed host:port:user:pass string");
        username = rem.slice(0, c3);
        password = rem.slice(c3 + 1);
      }
    }
  }

  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid host or port in ${raw}`);
  }

  const hostPort = host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
  const server = `${scheme}://${hostPort}`;
  const pwScheme = scheme === "socks5h" ? "socks5" : scheme;
  const encUser = username !== null ? encodeURIComponent(username) : "";
  const encPass = password !== null ? encodeURIComponent(password) : "";
  const url = username !== null ? `${scheme}://${encUser}:${encPass}@${hostPort}` : server;
  const maskedUrl = username !== null ? `${scheme}://${username}:****@${hostPort}` : server;

  return {
    scheme,
    host,
    port,
    has_auth: username !== null,
    masked_url: maskedUrl,
    formats: {
      url,
      antidetect: username !== null ? `${hostPort}:${username}:${password ?? ""}` : hostPort,
      playwright:
        username !== null
          ? { server: `${pwScheme}://${hostPort}`, username, password: password ?? "" }
          : { server: `${pwScheme}://${hostPort}` },
      puppeteer:
        username !== null
          ? { arg: `--proxy-server=${pwScheme}://${hostPort}`, authenticate: { username, password: password ?? "" } }
          : { arg: `--proxy-server=${pwScheme}://${hostPort}` },
      requests_python: { http: url, https: url },
      curl:
        username !== null
          ? `curl -x ${server} -U '${username}:${password ?? ""}' https://api.ipify.org?format=json`
          : `curl -x ${server} https://api.ipify.org?format=json`,
    },
  };
}

export function buildGeoProxyTool({
  username,
  password,
  preset = "hasproxy-residential",
  scheme = "socks5",
  host = null,
  port = null,
  country = null,
  state = null,
  city = null,
  asn = null,
  session = null,
  sticky_minutes = null,
}) {
  if (!username || !password) throw new Error("username and password are required");
  const pKey = String(preset).toLowerCase().trim();
  const sClean = String(scheme).toLowerCase().trim();
  const isSocks = sClean.startsWith("socks");
  const resolvedSession = sticky_minutes && !session ? genSession(10) : session;
  const isSticky = Boolean(resolvedSession || sticky_minutes);

  let gwHost = host;
  let gwPort = port ? Number(port) : null;
  let builtUser;

  if (pKey === "hasproxy-residential") {
    gwHost = gwHost || "p1.hasproxy.com";
    gwPort = gwPort || (isSocks ? (isSticky ? 12000 : 11000) : isSticky ? 10000 : 9000);
    const parts = [String(username).trim()];
    if (!parts[0].includes("-type-residential")) parts.push("type-residential");
    if (country) parts.push(`country-${slug(country)}`);
    if (state) parts.push(`state-${slug(state)}`);
    if (city) parts.push(`city-${slug(city)}`);
    if (asn) parts.push(`asn-${slug(String(asn).replace(/^as/i, ""))}`);
    if (sticky_minutes) parts.push(`lifetime-${Math.trunc(Number(sticky_minutes))}`);
    if (resolvedSession) parts.push(`session-${resolvedSession}`);
    builtUser = parts.join("-");
  } else if (pKey === "hasproxy-premium") {
    gwHost = gwHost || "rs.hasproxy.com";
    gwPort = gwPort || (isSocks ? 1082 : 8082);
    const parts = [String(username).trim()];
    if (country) parts.push(`country=${slug(country)}`);
    if (state) parts.push(`state=${slug(state)}`);
    if (city) parts.push(`city=${slug(city)}`);
    parts.push("mode=normal");
    if (resolvedSession) parts.push(`session=${resolvedSession}`);
    if (sticky_minutes) parts.push(`time=${Math.trunc(Number(sticky_minutes))}`);
    builtUser = parts.join("+");
  } else {
    if (!gwHost || !gwPort) throw new Error("host and port are required for generic presets");
    const sep = pKey === "plus" ? "+" : "-";
    const kv = pKey === "plus" ? "=" : "-";
    const parts = [String(username).trim()];
    if (country) parts.push(`country${kv}${slug(country)}`);
    if (state) parts.push(`state${kv}${slug(state)}`);
    if (city) parts.push(`city${kv}${slug(city)}`);
    if (resolvedSession) parts.push(`session${kv}${resolvedSession}`);
    if (sticky_minutes) parts.push(`time${kv}${Math.trunc(Number(sticky_minutes))}`);
    builtUser = parts.join(sep);
  }

  return parseProxyTool({
    proxy: `${sClean}://${gwHost}:${gwPort}:${builtUser}:${password}`,
    default_scheme: sClean,
  });
}

export function generateAntidetectProfilesTool({
  username,
  password,
  countries = ["us", "gb", "de"],
  state = null,
  city = null,
  count = 5,
  protocol = "socks5",
  sticky_minutes = 1440,
  preset = "hasproxy-residential",
  format = "dolphin",
}) {
  if (!username || !password) throw new Error("username and password are required");
  const cList = (Array.isArray(countries) ? countries : String(countries).split(","))
    .map((c) => slug(c))
    .filter(Boolean);
  const total = Math.min(Math.max(Math.trunc(Number(count) || 5), 1), 200);

  const profiles = [];
  for (let i = 1; i <= total; i++) {
    const country = cList[(i - 1) % cList.length] || "us";
    const session = `pr${String(i).padStart(2, "0")}${crypto.randomBytes(3).toString("hex")}`;
    const built = buildGeoProxyTool({
      username,
      password,
      preset,
      scheme: protocol,
      country,
      state,
      city,
      session,
      sticky_minutes,
    });
    profiles.push({
      profile: `profile-${i}`,
      country,
      session,
      line:
        format === "gologin" || format === "uri"
          ? built.formats.url
          : format === "playwright"
            ? built.formats.playwright
            : `${protocol}://${built.formats.antidetect}`,
    });
  }
  return { count: profiles.length, preset, protocol, sticky_minutes, format, profiles };
}

export function auditProxyProfilesTool({ lines }) {
  const arr = (Array.isArray(lines) ? lines : String(lines ?? "").split(/\r?\n/))
    .map((l) => String(l).trim())
    .filter((l) => l && !l.startsWith("#"));

  const seenExact = new Map();
  const seenSessions = new Map();
  const duplicateLines = [];
  const duplicateSessions = [];
  const missingSessionLines = [];
  const countries = {};

  arr.forEach((line, idx) => {
    const n = idx + 1;
    if (seenExact.has(line)) duplicateLines.push({ line: n, firstSeenAt: seenExact.get(line) });
    else seenExact.set(line, n);

    const sm = line.match(/(?:session[=-])([a-zA-Z0-9_]+)/i);
    if (sm) {
      if (seenSessions.has(sm[1])) duplicateSessions.push({ session: sm[1], line: n, firstSeenAt: seenSessions.get(sm[1]) });
      else seenSessions.set(sm[1], n);
    } else {
      missingSessionLines.push(n);
    }
    const cm = line.match(/(?:country[=-])([a-z]{2})/i);
    const cc = cm ? cm[1].toLowerCase() : "unknown";
    countries[cc] = (countries[cc] || 0) + 1;
  });

  return {
    total: arr.length,
    unique_sessions: seenSessions.size,
    duplicate_lines: duplicateLines,
    duplicate_sessions: duplicateSessions,
    missing_session_lines: missingSessionLines,
    countries,
    healthy: duplicateLines.length === 0 && duplicateSessions.length === 0 && missingSessionLines.length === 0,
  };
}

export async function lookupIpGeoTool({ ip = "" } = {}) {
  const cleanIp = String(ip ?? "").trim();
  const url = cleanIp
    ? `https://hasproxy.com/api/tools/ip-lookup?ip=${encodeURIComponent(cleanIp)}`
    : "https://hasproxy.com/api/tools/my-ip";

  const res = await fetch(url, { headers: { "User-Agent": "hasproxy-mcp/1.0.0" } });
  if (!res.ok) throw new Error(`IP lookup failed with HTTP ${res.status}`);
  const data = await res.json();

  if (!cleanIp && data.ip) {
    const geoRes = await fetch(`https://hasproxy.com/api/tools/ip-lookup?ip=${encodeURIComponent(data.ip)}`, {
      headers: { "User-Agent": "hasproxy-mcp/1.0.0" },
    });
    if (geoRes.ok) return await geoRes.json();
  }
  return data;
}

export function estimateProxyBandwidthTool({
  requests_per_day,
  avg_response_kb = 250,
  retry_overhead_pct = 20,
}) {
  const reqs = Number(requests_per_day);
  const kb = Number(avg_response_kb);
  const overhead = Math.max(0, Number(retry_overhead_pct) || 0);
  if (!Number.isFinite(reqs) || reqs <= 0) throw new Error("requests_per_day must be > 0");
  if (!Number.isFinite(kb) || kb <= 0) throw new Error("avg_response_kb must be > 0");

  const monthlyGbRaw = (reqs * 30 * kb) / (1024 * 1024);
  const monthlyGbWithRetries = Number((monthlyGbRaw * (1 + overhead / 100)).toFixed(2));
  const resiUsd = Number((monthlyGbWithRetries * 1.0).toFixed(2));
  const resiCryptoUsd = Number((resiUsd / 1.05).toFixed(2));
  const premUsd = Number((monthlyGbWithRetries * 3.0).toFixed(2));

  const recommendation =
    monthlyGbWithRetries >= 200
      ? "Unlimited Residential (5 Mbps–1 Gbps on :32123, unmetered GB)"
      : "Residential ($1.00/GB flat, never expires, SOCKS5 UDP, ~$0.95/GB with +5% crypto bonus on $5+)";

  return {
    requests_per_day: reqs,
    avg_response_kb: kb,
    retry_overhead_pct: overhead,
    estimated_monthly_gb: monthlyGbWithRetries,
    cost_comparison_usd: {
      hasproxy_residential_flat: resiUsd,
      hasproxy_residential_with_5pct_crypto_bonus: resiCryptoUsd,
      hasproxy_premium_residential: premUsd,
    },
    recommendation,
    pricing_url: "https://hasproxy.com/en/pricing",
    calculator_url: "https://hasproxy.com/en/tools/bandwidth-calculator",
  };
}

export const HASPROXY_PROTOCOLS_DOC = {
  provider: "HasProxy",
  website: "https://hasproxy.com",
  protocols_url: "https://hasproxy.com/en/protocols",
  pricing_url: "https://hasproxy.com/en/pricing",
  networks: [
    {
      name: "Residential",
      price: "$1.00/GB flat (never expires, starts at 1 GB)",
      pool: "25M+ ISP IPs across 195+ countries",
      gateway: "p1.hasproxy.com",
      ports: {
        http_rotating: 9000,
        http_sticky_24h: 10000,
        socks5_rotating: 11000,
        socks5_sticky_24h: 12000,
      },
      socks5_udp: "Full RFC 1928 UDP ASSOCIATE verified (WebRTC STUN 19302, QUIC/HTTP3 443, UDP DNS 53)",
      targeting: ["country", "state", "city", "asn"],
      auth: ["username/password", "IP whitelist"],
    },
    {
      name: "Premium Residential",
      price: "$3.00/GB flat (never expires, starts at 1 GB)",
      pool: "60M+ cleaner ISP pool across 195+ countries",
      gateway: "rs.hasproxy.com",
      ports: { http: 8082, socks5_tcp: 1082 },
      socks5_udp: "TCP only (no UDP); supports sticky sessions up to 7 days (+time=10080)",
      targeting: ["country", "city"],
      auth: ["username/password", "IP whitelist"],
    },
    {
      name: "Unlimited Residential",
      price: "Unmetered GB speed tiers (5 Mbps–1 Gbps, hourly/daily/weekly/monthly)",
      gateway: "Dedicated host per order",
      ports: { http_and_socks5: 32123 },
      socks5_udp: "Verified WebRTC STUN (19302) & QUIC (443); UDP 53/123 filtered for anti-DDoS",
      targeting: ["country", "state"],
      auth: ["username/password", "IP whitelist"],
    },
  ],
  payments: "No KYC (email-only signup), Stripe cards & 50+ cryptocurrencies (+5% automatic bonus on $5+ crypto top-ups, up to $25 per deposit).",
};
