function normalizeIpv4Literal(host: string): string | null {
  // Single integer (decimal or hex) e.g. 2130706433 or 0x7f000001
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(host)) {
    const num = Number(host);
    if (Number.isInteger(num) && num >= 0 && num <= 0xffffffff) {
      return [
        (num >>> 24) & 255,
        (num >>> 16) & 255,
        (num >>> 8) & 255,
        num & 255
      ].join(".");
    }
    return null;
  }
  // Dotted octal/hex/decimal shorthand (e.g. 0177.0.0.1 or 127.1)
  if (/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){1,3}$/i.test(host)) {
    const parts = host.split(".").map((p) => {
      if (/^0x/i.test(p)) return parseInt(p, 16);
      if (/^0\d+$/.test(p)) return parseInt(p, 8);
      return parseInt(p, 10);
    });
    if (parts.some((n) => Number.isNaN(n) || n < 0)) return null;
    let num = 0;
    if (parts.length === 4 && parts.every((n) => n <= 255)) {
      return parts.join(".");
    }
    if (parts.length === 2 && parts[0] <= 255 && parts[1] <= 0xffffff) {
      num = (parts[0] << 24) | parts[1];
    } else if (
      parts.length === 3 &&
      parts[0] <= 255 &&
      parts[1] <= 255 &&
      parts[2] <= 0xffff
    ) {
      num = (parts[0] << 24) | (parts[1] << 16) | parts[2];
    } else {
      return null;
    }
    const u = num >>> 0;
    return [
      (u >>> 24) & 255,
      (u >>> 16) & 255,
      (u >>> 8) & 255,
      u & 255
    ].join(".");
  }
  return null;
}

function isBlockedIpv4(ip: string): boolean {
  const octets = ip.split(".").map(Number);
  if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = octets;
  return (
    a === 0 || // 0.0.0.0/8
    a === 10 || // 10.0.0.0/8
    a === 127 || // 127.0.0.0/8 loopback
    (a === 100 && b >= 64 && b <= 127) || // 100.64.0.0/10 CGNAT / Alibaba metadata
    (a === 169 && b === 254) || // 169.254.0.0/16 link-local / cloud metadata
    (a === 172 && b >= 16 && b <= 31) || // 172.16.0.0/12
    (a === 192 && b === 168) || // 192.168.0.0/16
    a >= 224 // multicast & reserved
  );
}

function extractMappedIpv4(ipv6: string): string | null {
  const dotted = ipv6.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
  if (dotted) return dotted[1];
  const hex = ipv6.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (hex) {
    const hi = parseInt(hex[1], 16);
    const lo = parseInt(hex[2], 16);
    return `${(hi >>> 8) & 255}.${hi & 255}.${(lo >>> 8) & 255}.${lo & 255}`;
  }
  return null;
}

export function isSafePublicUrl(
  rawUrl: string
): { ok: true; url: URL } | { ok: false; error: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: "Invalid URL format." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: "Only http and https URLs are supported." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "Embedded URL credentials are not allowed." };
  }
  const rawHost = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  const host = rawHost.startsWith("[") && rawHost.endsWith("]")
    ? rawHost.slice(1, -1)
    : rawHost;
  const blockedHosts = new Set([
    "localhost",
    "0.0.0.0",
    "::",
    "::1",
    "metadata",
    "metadata.google.internal",
    "metadata.goog"
  ]);
  const mappedV4 = extractMappedIpv4(host);
  const normalizedV4 = mappedV4 || normalizeIpv4Literal(host);
  if (
    blockedHosts.has(host) ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localhost") ||
    /^fc[0-9a-f]{2}:/i.test(host) ||
    /^fd[0-9a-f]{2}:/i.test(host) ||
    /^fe[89ab][0-9a-f]:/i.test(host) ||
    (normalizedV4 !== null && isBlockedIpv4(normalizedV4)) ||
    isBlockedIpv4(host)
  ) {
    return {
      ok: false,
      error: "Private, loopback, CGNAT, IPv6-mapped, and metadata addresses are blocked."
    };
  }
  return { ok: true, url: parsed };
}

export function evaluateCalculation(
  a: number,
  b: number,
  operator: "+" | "-" | "*" | "/" | "%"
): { expression: string; result: number } | { error: string } {
  if ((operator === "/" || operator === "%") && b === 0) {
    return { error: "Division by zero" };
  }
  const ops: Record<typeof operator, (x: number, y: number) => number> = {
    "+": (x, y) => x + y,
    "-": (x, y) => x - y,
    "*": (x, y) => x * y,
    "/": (x, y) => x / y,
    "%": (x, y) => x % y
  };
  return { expression: `${a} ${operator} ${b}`, result: ops[operator](a, b) };
}

export function formatTimeInZone(
  timeZone?: string
): { timeZone: string; formatted: string } | { error: string } {
  const tz = (timeZone || "UTC").trim();
  try {
    const formatted = new Intl.DateTimeFormat("en-US", {
      dateStyle: "full",
      timeStyle: "long",
      timeZone: tz
    }).format(new Date());
    return { timeZone: tz, formatted };
  } catch {
    return { error: `Unknown IANA timezone: ${tz}` };
  }
}

export function inspectJsonString(text: string): Record<string, unknown> {
  try {
    const value: unknown = JSON.parse(text);
    const kind = Array.isArray(value)
      ? "array"
      : value === null
        ? "null"
        : typeof value;
    const keys =
      value !== null && typeof value === "object" && !Array.isArray(value)
        ? Object.keys(value)
        : [];
    return {
      valid: true,
      type: kind,
      keys,
      length: Array.isArray(value) ? value.length : keys.length
    };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : "Invalid JSON"
    };
  }
}

export function jsonToTypeScript(
  jsonText: string,
  rootName = "Root"
): { typescript: string } | { error: string } {
  const safeName = rootName.replace(/[^A-Za-z0-9_]/g, "") || "Root";
  try {
    const parsed: unknown = JSON.parse(jsonText);
    const inferType = (val: unknown, indent = "  "): string => {
      if (val === null) return "null";
      if (Array.isArray(val)) {
        if (val.length === 0) return "unknown[]";
        return `${inferType(val[0], indent)}[]`;
      }
      if (typeof val === "object") {
        const entries = Object.entries(val as Record<string, unknown>);
        if (entries.length === 0) return "Record<string, unknown>";
        const lines = entries.map(
          ([k, v]) =>
            `${indent}${/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(k) ? k : JSON.stringify(k)}: ${inferType(v, indent + "  ")};`
        );
        return `{\n${lines.join("\n")}\n${indent.slice(2)}}`;
      }
      return typeof val;
    };
    const body = inferType(parsed);
    const ts =
      parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
        ? `export interface ${safeName} ${body}`
        : `export type ${safeName} = ${body};`;
    return { typescript: ts };
  } catch (err) {
    return { error: err instanceof Error ? err.message : "Invalid JSON" };
  }
}

export function testRegex(
  pattern: string,
  text: string,
  flags = "g"
):
  | { count: number; matches: Array<{ match: string; groups: string[] }> }
  | { error: string } {
  try {
    const safeFlags = flags.includes("g") ? flags : `${flags}g`;
    const rx = new RegExp(pattern, safeFlags);
    const matches = [...text.matchAll(rx)].slice(0, 50).map((m) => ({
      match: m[0],
      groups: m.slice(1)
    }));
    return { count: matches.length, matches };
  } catch (err) {
    return { error: err instanceof Error ? err.message : "Invalid RegExp" };
  }
}

export function parseCronSummary(
  expr: string
): Record<string, string> | { error: string } {
  const parts = expr.trim().split(/\s+/);
  if (parts.length !== 5) {
    return {
      error: "Cron must have 5 space-separated fields: min hour dom month dow."
    };
  }
  const [minute, hour, dayOfMonth, month, dayOfWeek] = parts;
  return {
    minute,
    hour,
    dayOfMonth,
    month,
    dayOfWeek,
    summary: `Runs at minute=${minute}, hour=${hour}, dom=${dayOfMonth}, month=${month}, dow=${dayOfWeek}`
  };
}

export function scorePasswordEntropy(secret: string) {
  if (!secret) {
    return {
      length: 0,
      entropyBits: 0,
      strength: "empty"
    };
  }
  let pool = 0;
  const classes = {
    lower: /[a-z]/.test(secret),
    upper: /[A-Z]/.test(secret),
    digit: /[0-9]/.test(secret),
    symbol: /[^A-Za-z0-9]/.test(secret)
  };
  if (classes.lower) pool += 26;
  if (classes.upper) pool += 26;
  if (classes.digit) pool += 10;
  if (classes.symbol) pool += 32;
  const entropyBits =
    Math.round(secret.length * Math.log2(Math.max(pool, 1)) * 10) / 10;
  const strength =
    entropyBits >= 80
      ? "very-strong"
      : entropyBits >= 60
        ? "strong"
        : entropyBits >= 40
          ? "fair"
          : "weak";
  return {
    length: secret.length,
    poolSize: pool,
    entropyBits,
    strength,
    classes
  };
}

export function generateUuidOrSlug(mode: "uuid" | "slug", input?: string) {
  if (mode === "uuid") {
    return { mode, value: crypto.randomUUID() };
  }
  const raw = (input ?? "").trim().toLowerCase();
  const slug = raw.replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return { mode, value: slug || "item" };
}

export function buildMarkdownTable(headers: string[], rows: string[][]) {
  if (headers.length === 0) {
    return { error: "At least one header column is required." };
  }
  const escapeCell = (v: string) =>
    String(v ?? "")
      .replace(/\|/g, "\\|")
      .replace(/\r?\n/g, " ");
  const headerLine = `| ${headers.map(escapeCell).join(" | ")} |`;
  const sepLine = `| ${headers.map(() => "---").join(" | ")} |`;
  const rowLines = rows.map(
    (r) =>
      `| ${headers.map((_, idx) => escapeCell(r[idx] ?? "")).join(" | ")} |`
  );
  return {
    columns: headers.length,
    rowCount: rows.length,
    markdown: [headerLine, sepLine, ...rowLines].join("\n")
  };
}

export function parseJwtUnverified(token: string) {
  const parts = token.trim().split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1]) {
    return {
      validStructure: false,
      error: "JWT must contain 3 dot-separated segments."
    };
  }
  const decodePart = (segment: string) => {
    const padded =
      segment.replace(/-/g, "+").replace(/_/g, "/") +
      "===".slice((segment.length + 3) % 4);
    return JSON.parse(atob(padded)) as Record<string, unknown>;
  };
  try {
    const header = decodePart(parts[0]);
    const payload = decodePart(parts[1]);
    const exp = typeof payload.exp === "number" ? payload.exp : undefined;
    return {
      validStructure: true,
      header,
      payload,
      expired: exp !== undefined ? exp * 1000 < Date.now() : undefined
    };
  } catch (err) {
    return {
      validStructure: false,
      error:
        err instanceof Error ? err.message : "Malformed base64url JSON in JWT."
    };
  }
}

export function buildHttpCurlCommand(
  url: string,
  method: "GET" | "HEAD" | "POST" = "GET"
) {
  const safety = isSafePublicUrl(url);
  if (!safety.ok) {
    return { ok: false as const, error: safety.error };
  }
  const safeUrl = `'${safety.url.toString().replace(/'/g, "'\\''")}'`;
  const flags = method === "HEAD" ? "-sSI" : `-sS -X ${method}`;
  return {
    ok: true as const,
    url: safety.url.toString(),
    method,
    command: `curl ${flags} ${safeUrl}`
  };
}

export function detectSensitivePatterns(text: string) {
  const rules: Array<{ id: string; pattern: RegExp }> = [
    { id: "aws-access-key", pattern: /\bAKIA[0-9A-Z]{16}\b/g },
    { id: "github-token", pattern: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g },
    { id: "sk-api-key", pattern: /\bsk-[A-Za-z0-9_-]{20,}\b/g },
    { id: "groq-key", pattern: /\bgsk_[A-Za-z0-9]{20,}\b/g },
    {
      id: "private-key",
      pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g
    }
  ];
  const findings: Array<{ rule: string; count: number }> = [];
  for (const r of rules) {
    const matches = text.match(r.pattern);
    if (matches && matches.length > 0) {
      findings.push({ rule: r.id, count: matches.length });
    }
  }
  return {
    clean: findings.length === 0,
    findingCount: findings.reduce((sum, f) => sum + f.count, 0),
    findings
  };
}

export function calculateSubnetCidr(cidr: string) {
  const match = cidr
    .trim()
    .match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
  if (!match)
    return { error: "Provide valid IPv4 CIDR (e.g. 192.168.10.0/24)." };
  const octets = match.slice(1, 5).map(Number);
  const prefix = Number(match[5]);
  if (octets.some((o) => o > 255) || prefix < 0 || prefix > 32) {
    return { error: "IPv4 octets must be 0-255 and prefix 0-32." };
  }
  const ip =
    ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>>
    0;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (ip & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  const toIp = (n: number) =>
    [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
  const total = 2 ** (32 - prefix);
  return {
    cidr: `${toIp(network)}/${prefix}`,
    network: toIp(network),
    broadcast: toIp(broadcast),
    netmask: toIp(mask),
    totalAddresses: total,
    usableHosts: prefix >= 31 ? total : Math.max(0, total - 2)
  };
}

export async function generateSriHash(
  content: string,
  alg: "SHA-256" | "SHA-384" | "SHA-512" = "SHA-384"
) {
  const bytes = new TextEncoder().encode(content);
  const digest = await crypto.subtle.digest(alg, bytes);
  let binary = "";
  for (const b of new Uint8Array(digest)) binary += String.fromCharCode(b);
  const b64 = btoa(binary);
  const prefix = alg.toLowerCase().replace("-", "");
  return { algorithm: alg, integrity: `${prefix}-${b64}` };
}

export function analyzeHeadersGrade(rawHeaders: string) {
  const lower = rawHeaders.toLowerCase();
  const checks = [
    { name: "strict-transport-security", weight: 25 },
    { name: "content-security-policy", weight: 25 },
    { name: "x-content-type-options", weight: 15 },
    { name: "x-frame-options", weight: 15 },
    { name: "referrer-policy", weight: 10 },
    { name: "permissions-policy", weight: 10 }
  ];
  const present: string[] = [];
  const missing: string[] = [];
  let score = 0;
  for (const ch of checks) {
    if (new RegExp(`^${ch.name}:`, "m").test(lower)) {
      present.push(ch.name);
      score += ch.weight;
    } else {
      missing.push(ch.name);
    }
  }
  const grade =
    score >= 90
      ? "A"
      : score >= 75
        ? "B"
        : score >= 55
          ? "C"
          : score >= 35
            ? "D"
            : "F";
  return { score, grade, present, missing };
}

export function parseCsvPreview(csvText: string, maxRows = 10) {
  const rows = csvText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (rows.length === 0) {
    return {
      headers: [] as string[],
      rowCount: 0,
      sample: [] as Record<string, string>[]
    };
  }
  const splitRow = (line: string) => {
    const out: string[] = [];
    let cur = "";
    let inQ = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        inQ = !inQ;
      } else if (ch === "," && !inQ) {
        out.push(cur.trim());
        cur = "";
      } else {
        cur += ch;
      }
    }
    out.push(cur.trim());
    return out;
  };
  const headers = splitRow(rows[0]);
  const dataRows = rows.slice(1);
  const sample = dataRows
    .slice(0, Math.min(20, Math.max(1, maxRows)))
    .map((r) => {
      const cols = splitRow(r);
      const obj: Record<string, string> = {};
      headers.forEach((h, i) => {
        obj[h || `col_${i + 1}`] = cols[i] ?? "";
      });
      return obj;
    });
  return { headers, rowCount: dataRows.length, sample };
}

export function diffTextLines(beforeText: string, afterText: string) {
  const before = beforeText.split(/\r?\n/);
  const after = afterText.split(/\r?\n/);
  const beforeSet = new Set(before);
  const afterSet = new Set(after);
  const removed = before.filter((l) => !afterSet.has(l));
  const added = after.filter((l) => !beforeSet.has(l));
  return {
    identical:
      removed.length === 0 && added.length === 0 && beforeText === afterText,
    removedCount: removed.length,
    addedCount: added.length,
    removed,
    added
  };
}

export function generateEnvTemplate(envText: string) {
  const out: string[] = [];
  let keys = 0;
  for (const raw of envText.split(/\r?\n/)) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      out.push(raw);
      continue;
    }
    const idx = raw.indexOf("=");
    if (idx === -1) {
      out.push(raw);
      continue;
    }
    const k = raw.slice(0, idx).trim();
    out.push(`${k}=your_${k.toLowerCase()}_here`);
    keys += 1;
  }
  return { keyCount: keys, template: out.join("\n") };
}

export function auditMcp2026Stateless(configText: string) {
  const txt = String(configText || "");
  const warnings: string[] = [];
  if (/Mcp-Session-Id/i.test(txt)) {
    warnings.push("Legacy Mcp-Session-Id found (removed in MCP 2026-07-28 stateless spec).");
  }
  if (!/oauth\s*2\.1|pkce/i.test(txt)) {
    warnings.push("Missing OAuth 2.1 + PKCE marker.");
  }
  if (!/\biss\b|rfc\s*9207/i.test(txt)) {
    warnings.push("Missing RFC 9207 'iss' validation (mix-up attack mitigation).");
  }
  if (!/Mcp-Method|Mcp-Name/i.test(txt)) {
    warnings.push("Missing Mcp-Method / Mcp-Name stateless routing headers.");
  }
  return {
    spec: "MCP 2026-07-28",
    ok: warnings.length === 0,
    warningCount: warnings.length,
    warnings
  };
}

export function auditPqcCryptoConfig(snippet: string) {
  const txt = String(snippet || "");
  const weak: string[] = [];
  if (/\b(?:md5|sha-?1|rc4|3des)\b/i.test(txt)) weak.push("deprecated-hash-or-cipher");
  if (/\brsa[-_ ]?(?:1024|2048)\b/i.test(txt)) weak.push("quantum-vulnerable-rsa");
  if (/\btlsv?1(?:\.[01])?(?!\.\d)\b/i.test(txt)) weak.push("legacy-tls");
  const pqcReady = /ml-?kem|x25519mlkem768|ml-?dsa|slh-?dsa/i.test(txt);
  return {
    standards: ["FIPS 203 ML-KEM", "FIPS 204 ML-DSA", "FIPS 205 SLH-DSA"],
    pqcReady,
    weak,
    status: weak.length ? "upgrade-required" : pqcReady ? "pqc-ready" : "review"
  };
}

export function auditOwaspAgenticRisks(configOrPrompt: string) {
  const txt = String(configOrPrompt || "");
  const findings: Array<{ id: string; severity: "critical" | "high" | "medium"; issue: string }> = [];
  if (/ignore\s+(?:previous|all)\s+instructions|reveal\s+system\s+prompt|override\s+rules/i.test(txt)) {
    findings.push({ id: "ASI01", severity: "critical", issue: "Potential Agent Goal Hijack / prompt-injection directive detected." });
  }
  if (/shell\s*[:=]\s*true|exec\s*\(|child_process|eval\s*\(|dangerouslyAllow/i.test(txt)) {
    findings.push({ id: "ASI05", severity: "high", issue: "Unrestricted code/shell execution pattern detected without sandbox markers." });
  }
  if (/(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{32,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/.test(txt)) {
    findings.push({ id: "ASI03", severity: "critical", issue: "Hardcoded secret or private key pattern detected (Identity & Privilege Abuse risk)." });
  }
  if (/mcp/i.test(txt) && !/allowlist|auth|pkce|approval|human-in-the-loop/i.test(txt)) {
    findings.push({ id: "ASI02", severity: "high", issue: "MCP/tool configuration lacks explicit allowlist, OAuth 2.1/PKCE, or human-approval guardrail." });
  }
  if (!/audit|log|trace|hash-chain/i.test(txt) && /agent|tool/i.test(txt)) {
    findings.push({ id: "ASI10", severity: "medium", issue: "Agent/tool snippet lacks explicit audit/telemetry logging marker." });
  }
  return {
    standard: "OWASP Agentic Top 10 (2026) ASI01-ASI10",
    riskCount: findings.length,
    status: findings.some((f) => f.severity === "critical") ? "critical" : findings.length ? "review" : "pass",
    findings
  };
}

export function buildSarifFinding(params: {
  ruleId: string;
  message: string;
  level?: "error" | "warning" | "note";
  uri?: string;
  toolName?: string;
  toolVersion?: string;
}) {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: params.toolName || "agent-starter-security",
            version: params.toolVersion || "2.8.0"
          }
        },
        results: [
          {
            ruleId: params.ruleId,
            level: params.level || "warning",
            message: { text: params.message },
            locations: params.uri
              ? [{ physicalLocation: { artifactLocation: { uri: params.uri } } }]
              : []
          }
        ]
      }
    ]
  };
}

export function triageCveRisk(input: {
  cvssScore: number;
  epssPercent: number;
  inCisaKev?: boolean;
}) {
  const cvss = Math.min(10, Math.max(0, Number(input.cvssScore) || 0));
  const epss = Math.min(100, Math.max(0, Number(input.epssPercent) || 0));
  const kev = Boolean(input.inCisaKev);
  const priority =
    kev || (cvss >= 9 && epss >= 20)
      ? "P0-Immediate"
      : cvss >= 7 || epss >= 10
        ? "P1-7d"
        : cvss >= 4 || epss >= 1
          ? "P2-30d"
          : "P3-Backlog";
  return {
    standard: "CVSS v4.0 + EPSS v4 + CISA KEV",
    cvssScore: cvss,
    epssPercent: epss,
    inCisaKev: kev,
    priority,
    euCra24hAlert: kev
  };
}

export function auditEmailAuthDns(dnsText: string) {
  const t = String(dnsText || "");
  const spf = /v=spf1\b/i.test(t);
  const hardFail = /-all\b/i.test(t);
  const plusAll = /\+all\b/i.test(t);
  const dmarc = /v=dmarc1\b/i.test(t);
  const dmarcEnforced = /p=(?:reject|quarantine)\b/i.test(t);
  const dkim = /v=dkim1\b|_domainkey/i.test(t);
  const mtaSts = /v=STSv1\b|_mta-sts/i.test(t);
  const issues: string[] = [];
  if (!spf) issues.push("Missing SPF (v=spf1).");
  else if (plusAll) issues.push("SPF '+all' allows spoofing.");
  else if (!hardFail) issues.push("Prefer SPF '-all'.");
  if (!dmarc) issues.push("Missing DMARC (v=DMARC1).");
  else if (!dmarcEnforced) issues.push("DMARC policy is p=none.");
  if (!dkim) issues.push("No DKIM marker found.");
  if (!mtaSts) issues.push("Add MTA-STS (v=STSv1) for mail transport TLS.");
  const score = Math.max(
    0,
    100 -
      (spf ? 0 : 25) -
      (plusAll ? 35 : hardFail ? 0 : 10) -
      (dmarc ? 0 : 25) -
      (dmarcEnforced ? 0 : 15) -
      (dkim ? 0 : 15) -
      (mtaSts ? 0 : 10)
  );
  return { score, spf, dmarc, dkim, mtaSts, issues };
}

export function generateOpenVex(product: string, cve: string, status: "not_affected" | "affected" | "fixed" | "under_investigation") {
  const safeCve = cve.trim().toUpperCase().replace(/[^A-Z0-9-]/g, "") || "CVE-2026-0000";
  return {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": `https://ratan-patel.github.io/vex/${safeCve.toLowerCase()}`,
    author: "agent-starter",
    timestamp: new Date().toISOString(),
    version: 1,
    statements: [
      {
        vulnerability: { name: safeCve },
        products: [{ "@id": `pkg:generic/${product.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, "-") || "app"}` }],
        status
      }
    ]
  };
}

export function generateSigmaRule(title: string, indicator: string, attackTag = "attack.ta0005") {
  const cleanTitle = title.trim().replace(/[\r\n:]+/g, " ").slice(0, 120) || "Detection Rule";
  const cleanInd = indicator.trim().replace(/[\r\n"]+/g, " ").slice(0, 200);
  const tag = attackTag.toLowerCase().replace(/[^a-z0-9._-]/g, "");
  return {
    standard: "Sigma v2 + MITRE ATT&CK v20",
    yaml: [
      `title: ${cleanTitle}`,
      `status: experimental`,
      `tags:`,
      `  - ${tag}`,
      `logsource:`,
      `  category: ai_gateway`,
      `detection:`,
      `  selection:`,
      `    message|contains: "${cleanInd}"`,
      `  condition: selection`,
      `level: high`
    ].join("\n")
  };
}
