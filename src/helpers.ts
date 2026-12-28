export const APP_VERSION = "2.8.0";

const MAX_REDIRECTS = 5;
const FETCH_TIMEOUT_MS = 8000;
const MAX_FETCH_BYTES = 256 * 1024;
const PREVIEW_CHAR_LIMIT = 8000;
const MAX_REGEX_PATTERN_LENGTH = 200;
const MAX_REGEX_TEXT_LENGTH = 10000;
const MAX_REGEX_MATCHES = 50;

const NEGATION_PREFIX_RE =
  /\b(?:no|not|without|never|lacks?|lacking|missing|absent|omit(?:s|ted|ting)?|disable[sd]?|disabling|forbid(?:s|den)?|prohibit(?:s|ed)?|ban(?:s|ned)?|block(?:s|ed)?|reject(?:s|ed)?|remove[sd]?|avoid(?:s|ed|ing)?|drop(?:s|ped)?|strip(?:s|ped)?|eliminat(?:e|ed|es|ing)|turn(?:s|ed)?\s+off|don't|doesn't|didn't|isn't|aren't|won't|can't|cannot|shouldn't|mustn't|no\s+longer)\b/i;

const NEGATION_SUFFIX_RE =
  /^(?:\s*(?:and|or|\/)\s+[\w.+-]+)?\s*(?:[:=]\s*(?:false|0|off|none|disabled|no|null)\b|\s*(?:is|are|was|were)?\s*(?:disabled|off|removed|absent|missing|blocked|forbidden|prohibited|disallowed|unsupported|not\s+(?:enabled|used|present|configured|set|required|supported|implemented))\b)/i;

function splitClauses(text: string): string[] {
  return text
    .split(
      /\r?\n|;|,|(?<=[.!?])\s+|\s+\b(?:but|however|whereas|although|though)\b\s+|\s+\b(?:and|while)\s+(?=(?:has|have|with|requires?|enforces?|enables?|uses?|supports?|includes?|provides?|sets?|adds?|keeps?|maintains?|permits?|allows?)\b)|[()[\]]/i
    )
    .map((c) => c.trim())
    .filter(Boolean);
}

function isMatchNegated(
  clause: string,
  startIndex: number,
  endIndex: number
): boolean {
  const prefix = clause.slice(Math.max(0, startIndex - 80), startIndex);
  if (NEGATION_PREFIX_RE.test(prefix)) return true;
  const suffix = clause.slice(endIndex, endIndex + 48);
  if (NEGATION_SUFFIX_RE.test(suffix)) return true;
  return false;
}

function toGlobalRegex(pattern: RegExp): RegExp {
  const flags = pattern.flags.includes("g")
    ? pattern.flags
    : `${pattern.flags}g`;
  return new RegExp(pattern.source, flags);
}

function hasAffirmativeMatch(text: string, pattern: RegExp): boolean {
  for (const clause of splitClauses(text)) {
    const rx = toGlobalRegex(pattern);
    let m: RegExpExecArray | null;
    while ((m = rx.exec(clause)) !== null) {
      if (m[0].length === 0) {
        rx.lastIndex += 1;
        continue;
      }
      if (!isMatchNegated(clause, m.index, m.index + m[0].length)) {
        return true;
      }
    }
  }
  return false;
}

function hasNegatedMatch(text: string, pattern: RegExp): boolean {
  for (const clause of splitClauses(text)) {
    const rx = toGlobalRegex(pattern);
    let m: RegExpExecArray | null;
    while ((m = rx.exec(clause)) !== null) {
      if (m[0].length === 0) {
        rx.lastIndex += 1;
        continue;
      }
      if (isMatchNegated(clause, m.index, m.index + m[0].length)) {
        return true;
      }
    }
  }
  return false;
}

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
    const parts: number[] = [];
    for (const p of host.split(".")) {
      if (/^0x/i.test(p)) {
        parts.push(parseInt(p, 16));
      } else if (/^0\d+$/.test(p)) {
        if (!/^0[0-7]+$/.test(p)) return null;
        parts.push(parseInt(p, 8));
      } else {
        parts.push(parseInt(p, 10));
      }
    }
    if (parts.some((n) => Number.isNaN(n) || n < 0)) return null;
    if (parts.length === 4 && parts.every((n) => n <= 255)) {
      return parts.join(".");
    }
    let num = 0;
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
    return [(u >>> 24) & 255, (u >>> 16) & 255, (u >>> 8) & 255, u & 255].join(
      "."
    );
  }
  return null;
}

function isBlockedIpv4(ip: string): boolean {
  const octets = ip.split(".").map(Number);
  if (
    octets.length !== 4 ||
    octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)
  ) {
    return false;
  }
  const [a, b, c, d] = octets;
  return (
    a === 0 || // 0.0.0.0/8
    a === 10 || // 10.0.0.0/8 RFC 1918
    a === 127 || // 127.0.0.0/8 loopback
    (a === 100 && b >= 64 && b <= 127) || // 100.64.0.0/10 CGNAT / Alibaba metadata
    (a === 168 && b === 63 && c === 129 && d === 16) || // Azure wireserver/metadata
    (a === 169 && b === 254) || // 169.254.0.0/16 link-local / cloud metadata
    (a === 172 && b >= 16 && b <= 31) || // 172.16.0.0/12 RFC 1918
    (a === 192 && b === 0 && c === 0) || // 192.0.0.0/24 IETF protocol assignments
    (a === 192 && b === 0 && c === 2) || // 192.0.2.0/24 TEST-NET-1
    (a === 192 && b === 88 && c === 99) || // 192.88.99.0/24 6to4 relay anycast
    (a === 192 && b === 168) || // 192.168.0.0/16 RFC 1918
    (a === 198 && (b === 18 || b === 19)) || // 198.18.0.0/15 benchmarking
    (a === 198 && b === 51 && c === 100) || // 198.51.100.0/24 TEST-NET-2
    (a === 203 && b === 0 && c === 113) || // 203.0.113.0/24 TEST-NET-3
    a >= 224 // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved
  );
}

function expandIpv6(raw: string): number[] | null {
  if (!raw.includes(":")) return null;
  let addr = raw.toLowerCase();
  // Convert trailing dotted IPv4 segment (e.g. ::ffff:127.0.0.1)
  const v4Tail = addr.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (v4Tail) {
    const octets = v4Tail[1].split(".").map(Number);
    if (octets.some((o) => Number.isNaN(o) || o < 0 || o > 255)) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    addr = `${addr.slice(0, -v4Tail[1].length)}${hi}:${lo}`;
  }
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 1) return null;
  const parts =
    halves.length === 2
      ? [...left, ...Array<string>(missing).fill("0"), ...right]
      : left;
  if (parts.length !== 8) return null;
  const groups: number[] = [];
  for (const p of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
    groups.push(parseInt(p, 16));
  }
  return groups;
}

function isBlockedIpv6Groups(g: number[]): boolean {
  const isAllZeroPrefix = (count: number) =>
    g.slice(0, count).every((n) => n === 0);
  // ::/96 (covers ::, ::1, deprecated IPv4-compatible)
  if (isAllZeroPrefix(6)) return true;
  // ::ffff:0:0/96 (IPv4-mapped)
  if (isAllZeroPrefix(5) && g[5] === 0xffff) return true;
  // ::ffff:0:0:0/96 (IPv4-translated RFC 2765)
  if (isAllZeroPrefix(4) && g[4] === 0xffff && g[5] === 0) return true;
  // 64:ff9b::/96 (NAT64 well-known prefix)
  if (
    g[0] === 0x0064 &&
    g[1] === 0xff9b &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0
  ) {
    return true;
  }
  // 64:ff9b:1::/48 (NAT64 local-use prefix)
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0x0001) return true;
  // 100::/64 (Discard-only RFC 6666)
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;
  // 2001::/32 (Teredo) and 2001:db8::/32 (Documentation)
  if (g[0] === 0x2001 && (g[1] === 0 || g[1] === 0x0db8)) return true;
  // 2002::/16 (6to4)
  if (g[0] === 0x2002) return true;
  // fc00::/7 (ULA)
  if ((g[0] & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (Link-local)
  if ((g[0] & 0xffc0) === 0xfe80) return true;
  // fec0::/10 (Deprecated site-local)
  if ((g[0] & 0xffc0) === 0xfec0) return true;
  // ff00::/8 (Multicast)
  if ((g[0] & 0xff00) === 0xff00) return true;
  return false;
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
  const isBracketed = rawHost.startsWith("[") && rawHost.endsWith("]");
  const host = isBracketed ? rawHost.slice(1, -1) : rawHost;
  if (!host || host.includes("%")) {
    return { ok: false, error: "Invalid or zone-scoped hostname blocked." };
  }
  const blockedHosts = new Set([
    "localhost",
    "0.0.0.0",
    "::",
    "::1",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.tencentyun.com",
    "instance-data"
  ]);
  const ipv6Groups =
    isBracketed || host.includes(":") ? expandIpv6(host) : null;
  const normalizedV4 = normalizeIpv4Literal(host);
  const looksNumericV4 =
    !isBracketed &&
    !host.includes(":") &&
    /^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+))*$/i.test(host);

  if (
    blockedHosts.has(host) ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localhost") ||
    host.endsWith(".metadata.goog") ||
    (isBracketed && ipv6Groups === null) ||
    (ipv6Groups !== null && isBlockedIpv6Groups(ipv6Groups)) ||
    (looksNumericV4 && normalizedV4 === null) ||
    (normalizedV4 !== null && isBlockedIpv4(normalizedV4)) ||
    isBlockedIpv4(host)
  ) {
    return {
      ok: false,
      error:
        "Private, loopback, CGNAT, NAT64, 6to4, reserved, IPv6-mapped, and metadata addresses are blocked."
    };
  }
  return { ok: true, url: parsed };
}

function isAllowedTextContentType(contentType: string): boolean {
  const mime = contentType.split(";")[0].trim().toLowerCase();
  if (!mime) return false;
  return (
    mime.startsWith("text/") ||
    mime === "application/json" ||
    mime === "application/xml" ||
    /^application\/[a-z0-9.+-]+\+(?:json|xml)$/.test(mime)
  );
}

export async function safeFetchPublicUrl(
  rawUrl: string,
  fetchImpl: typeof fetch = fetch
): Promise<
  | {
      url: string;
      status: number;
      contentType: string;
      bytesRead: number;
      truncated: boolean;
      preview: string;
    }
  | { error: string }
> {
  let currentUrl = rawUrl;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const check = isSafePublicUrl(currentUrl);
    if (!check.ok) return { error: check.error };

    let res: Response;
    try {
      res = await fetchImpl(check.url, {
        redirect: "manual",
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        headers: {
          "User-Agent": `CloudflareAgentStarter/${APP_VERSION}`
        }
      });
    } catch (err) {
      return {
        error:
          err instanceof Error
            ? `Fetch failed: ${err.message}`
            : "Fetch request failed or timed out."
      };
    }

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("location");
      await res.body?.cancel().catch(() => {});
      if (!location) {
        return {
          error: `Redirect response (${res.status}) missing Location header.`
        };
      }
      if (hop === MAX_REDIRECTS) {
        return { error: `Too many redirects (max ${MAX_REDIRECTS}).` };
      }
      try {
        currentUrl = new URL(location, check.url).toString();
      } catch {
        return { error: "Invalid redirect Location URL." };
      }
      continue;
    }

    const contentType = res.headers.get("content-type") ?? "";
    if (!isAllowedTextContentType(contentType)) {
      await res.body?.cancel().catch(() => {});
      return {
        error: `Disallowed Content-Type: ${contentType || "missing"}. Allowed: text/*, application/json, application/xml.`
      };
    }

    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    let truncated = false;

    if (res.body) {
      const reader = res.body.getReader();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value || value.byteLength === 0) continue;
          const remaining = MAX_FETCH_BYTES - totalBytes;
          if (value.byteLength >= remaining) {
            chunks.push(value.subarray(0, remaining));
            totalBytes += remaining;
            truncated = value.byteLength > remaining;
            await reader.cancel().catch(() => {});
            break;
          }
          chunks.push(value);
          totalBytes += value.byteLength;
        }
      } finally {
        reader.releaseLock();
      }
    }

    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    const body = new TextDecoder("utf-8", { fatal: false }).decode(merged);
    return {
      url: check.url.toString(),
      status: res.status,
      contentType,
      bytesRead: totalBytes,
      truncated,
      preview:
        body.length > PREVIEW_CHAR_LIMIT
          ? `${body.slice(0, PREVIEW_CHAR_LIMIT)}...`
          : body
    };
  }
  return { error: `Too many redirects (max ${MAX_REDIRECTS}).` };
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

function toValidTsIdentifier(raw: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9_$]/g, "");
  if (!cleaned) return "Root";
  return /^[0-9]/.test(cleaned) ? `_${cleaned}` : cleaned;
}

export function jsonToTypeScript(
  jsonText: string,
  rootName = "Root"
): { typescript: string } | { error: string } {
  const safeName = toValidTsIdentifier(rootName);
  try {
    const parsed: unknown = JSON.parse(jsonText);
    const inferType = (val: unknown, indent = "  "): string => {
      if (val === null) return "null";
      if (Array.isArray(val)) {
        if (val.length === 0) return "unknown[]";
        const uniqueTypes: string[] = [];
        for (const item of val) {
          const itemType = inferType(item, indent);
          if (!uniqueTypes.includes(itemType)) uniqueTypes.push(itemType);
        }
        if (uniqueTypes.length === 1) return `${uniqueTypes[0]}[]`;
        return `(${uniqueTypes.join(" | ")})[]`;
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
    const isPlainObj =
      parsed !== null && typeof parsed === "object" && !Array.isArray(parsed);
    const body = inferType(parsed);
    const ts =
      isPlainObj && Object.keys(parsed as Record<string, unknown>).length > 0
        ? `export interface ${safeName} ${body}`
        : `export type ${safeName} = ${body};`;
    return { typescript: ts };
  } catch (err) {
    return { error: err instanceof Error ? err.message : "Invalid JSON" };
  }
}

function hasOverlappingAlternation(groupSource: string): boolean {
  let depth = 0;
  let inCharClass = false;
  const branches: string[] = [];
  let start = 0;
  for (let i = 0; i < groupSource.length; i++) {
    const ch = groupSource[i];
    if (ch === "\\") {
      i++;
      continue;
    }
    if (ch === "[") inCharClass = true;
    else if (ch === "]") inCharClass = false;
    else if (!inCharClass) {
      if (ch === "(") depth++;
      else if (ch === ")") depth--;
      else if (ch === "|" && depth === 0) {
        branches.push(groupSource.slice(start, i));
        start = i + 1;
      }
    }
  }
  if (branches.length === 0) return false;
  branches.push(groupSource.slice(start));
  const normalized = branches.map((b) => b.replace(/^\?:/, ""));
  for (let i = 0; i < normalized.length; i++) {
    for (let j = i + 1; j < normalized.length; j++) {
      const a = normalized[i];
      const b = normalized[j];
      if (!a || !b) return true;
      if (a === b || a.startsWith(b) || b.startsWith(a)) return true;
    }
  }
  return false;
}

function readQuantifierAt(pattern: string, index: number): number {
  const ch = pattern[index];
  if (ch === "+" || ch === "*") return 1;
  if (ch === "{") {
    const m = pattern.slice(index).match(/^\{\d+(?:,\d*)?\}/);
    if (m) return m[0].length;
  }
  return 0;
}

function hasUnsafeRegex(pattern: string): boolean {
  interface Frame {
    start: number;
    hasQuantifier: boolean;
    hasBackref: boolean;
  }
  const stack: Frame[] = [];
  let inCharClass = false;
  let rootHasBackref = false;

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "\\") {
      const next = pattern[i + 1];
      if (next && /[1-9]/.test(next)) {
        if (stack.length > 0) stack[stack.length - 1].hasBackref = true;
        else rootHasBackref = true;
      }
      i++;
      continue;
    }
    if (inCharClass) {
      if (ch === "]") inCharClass = false;
      continue;
    }
    if (ch === "[") {
      inCharClass = true;
      continue;
    }
    if (ch === "(") {
      let bodyStart = i + 1;
      if (pattern[i + 1] === "?") {
        if (pattern[i + 2] === ":") bodyStart = i + 3;
        else if (
          pattern[i + 2] === "<" &&
          pattern[i + 3] !== "=" &&
          pattern[i + 3] !== "!"
        ) {
          const endName = pattern.indexOf(">", i + 3);
          if (endName !== -1) bodyStart = endName + 1;
        }
      }
      stack.push({ start: bodyStart, hasQuantifier: false, hasBackref: false });
      continue;
    }
    if (ch === ")") {
      const frame = stack.pop();
      if (!frame) continue;
      const qLen = readQuantifierAt(pattern, i + 1);
      if (qLen > 0) {
        if (frame.hasQuantifier || frame.hasBackref) return true;
        const inner = pattern.slice(frame.start, i);
        if (hasOverlappingAlternation(inner)) return true;
        if (stack.length > 0) stack[stack.length - 1].hasQuantifier = true;
        i += qLen;
      } else if (stack.length > 0 && frame.hasQuantifier) {
        stack[stack.length - 1].hasQuantifier = true;
      }
      continue;
    }
    const qLen = readQuantifierAt(pattern, i);
    if (qLen > 0) {
      if (stack.length > 0) stack[stack.length - 1].hasQuantifier = true;
      i += qLen - 1;
    }
  }
  return rootHasBackref && /(?:[+*]|\{\d+,)/.test(pattern);
}

export function testRegex(
  pattern: string,
  text: string,
  flags = "g"
):
  | { count: number; matches: Array<{ match: string; groups: string[] }> }
  | { error: string } {
  if (pattern.length > MAX_REGEX_PATTERN_LENGTH) {
    return {
      error: `Regex pattern exceeds max length (${MAX_REGEX_PATTERN_LENGTH}).`
    };
  }
  if (text.length > MAX_REGEX_TEXT_LENGTH) {
    return {
      error: `Input text exceeds max length (${MAX_REGEX_TEXT_LENGTH}).`
    };
  }
  const flagSet = new Set<string>();
  for (const ch of flags) {
    if (!"gimsuvy".includes(ch)) {
      return { error: `Unsupported regex flag: ${ch}` };
    }
    flagSet.add(ch);
  }
  flagSet.add("g");
  if (hasUnsafeRegex(pattern)) {
    return {
      error:
        "Potentially unsafe regex (nested quantifiers, overlapping alternation, or quantified backreference) blocked."
    };
  }
  try {
    const safeFlags = [...flagSet].join("");
    const rx = new RegExp(pattern, safeFlags);
    const matches: Array<{ match: string; groups: string[] }> = [];
    let m: RegExpExecArray | null;
    while (matches.length < MAX_REGEX_MATCHES && (m = rx.exec(text)) !== null) {
      matches.push({
        match: m[0],
        groups: m.slice(1).map((g) => g ?? "")
      });
      if (m[0].length === 0) {
        if (rx.lastIndex >= text.length) break;
        rx.lastIndex += 1;
      }
    }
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
      uniqueChars: 0,
      poolSize: 0,
      poolEntropyBits: 0,
      shannonEntropyBits: 0,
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

  const chars = [...secret];
  const length = chars.length;
  const freqs = new Map<string, number>();
  for (const ch of chars) {
    freqs.set(ch, (freqs.get(ch) ?? 0) + 1);
  }
  const uniqueChars = freqs.size;
  let shannonPerChar = 0;
  for (const count of freqs.values()) {
    const p = count / length;
    shannonPerChar -= p * Math.log2(p);
  }

  const poolEntropyBits =
    Math.round(length * Math.log2(Math.max(pool, 1)) * 10) / 10;
  const shannonEntropyBits = Math.round(length * shannonPerChar * 10) / 10;
  const uniqueRatio = uniqueChars / length;
  const uniquenessFactor = uniqueRatio < 0.4 ? Math.max(0.25, uniqueRatio) : 1;
  const entropyBits =
    Math.round(
      Math.min(poolEntropyBits, shannonEntropyBits * uniquenessFactor) * 10
    ) / 10;

  const strength =
    entropyBits >= 80
      ? "very-strong"
      : entropyBits >= 60
        ? "strong"
        : entropyBits >= 40
          ? "fair"
          : "weak";
  return {
    length,
    uniqueChars,
    poolSize: pool,
    poolEntropyBits,
    shannonEntropyBits,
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

function decodeBase64UrlJsonObject(segment: string): Record<string, unknown> {
  const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "===".slice((segment.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  const jsonText = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  const parsed: unknown = JSON.parse(jsonText);
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("JWT header and payload must be JSON objects.");
  }
  return parsed as Record<string, unknown>;
}

export function parseJwtUnverified(token: string) {
  const parts = token.trim().split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1]) {
    return {
      validStructure: false,
      error: "JWT must contain 3 dot-separated segments."
    };
  }
  try {
    const header = decodeBase64UrlJsonObject(parts[0]);
    const payload = decodeBase64UrlJsonObject(parts[1]);
    const warnings: string[] = [];
    if (typeof header.alg !== "string" || header.alg.toLowerCase() === "none") {
      warnings.push(
        'Insecure JWT algorithm "none" or missing alg claim (unsigned token).'
      );
    }
    if (!parts[2]) {
      warnings.push("JWT signature segment is empty.");
    }
    const exp = typeof payload.exp === "number" ? payload.exp : undefined;
    return {
      validStructure: true,
      header,
      payload,
      expired: exp !== undefined ? exp * 1000 < Date.now() : undefined,
      warnings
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

const SECRET_RULES: ReadonlyArray<{ id: string; pattern: RegExp }> = [
  { id: "aws-access-key", pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "github-token", pattern: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g },
  {
    id: "github-fine-grained-pat",
    pattern: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g
  },
  { id: "anthropic-api-key", pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { id: "openrouter-api-key", pattern: /\bsk-or-v1-[A-Za-z0-9]{20,}\b/g },
  {
    id: "sk-api-key",
    pattern: /\bsk-(?!ant-|or-v1-)(?:proj-)?[A-Za-z0-9_-]{20,}\b/g
  },
  { id: "google-api-key", pattern: /\bAIza[0-9A-Za-z_-]{32,}\b/g },
  { id: "groq-key", pattern: /\bgsk_[A-Za-z0-9]{20,}\b/g },
  { id: "huggingface-token", pattern: /\bhf_[A-Za-z0-9]{20,}\b/g },
  {
    id: "private-key",
    pattern:
      /-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY(?: BLOCK)?-----/g
  },
  {
    id: "database-url-credentials",
    pattern:
      /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqp|mssql):\/\/[^\s:@/]+:[^\s@/]+@[^\s]+/gi
  },
  {
    id: "jwt-token",
    pattern:
      /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g
  }
];

export function detectSensitivePatterns(text: string) {
  const findings: Array<{ rule: string; count: number }> = [];
  for (const r of SECRET_RULES) {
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
  if (!match) {
    return { error: "Provide valid IPv4 CIDR (e.g. 192.168.10.0/24)." };
  }
  const rawOctets = match.slice(1, 5);
  const rawPrefix = match[5];
  if (
    rawOctets.some((o) => o.length > 1 && o.startsWith("0")) ||
    (rawPrefix.length > 1 && rawPrefix.startsWith("0"))
  ) {
    return { error: "Leading zeros are not allowed in IPv4 CIDR notation." };
  }
  const octets = rawOctets.map(Number);
  const prefix = Number(rawPrefix);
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
  const headers = new Map<string, string[]>();
  for (const line of rawHeaders.split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const name = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();
    const existing = headers.get(name) ?? [];
    existing.push(value);
    headers.set(name, existing);
  }

  const present: string[] = [];
  const weak: string[] = [];
  const missing: string[] = [];
  const issues: string[] = [];
  let score = 0;

  const hsts = headers.get("strict-transport-security")?.[0];
  if (!hsts) {
    missing.push("strict-transport-security");
  } else {
    const maxAgeMatch = hsts.match(/\bmax-age\s*=\s*(\d+)/i);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : NaN;
    if (Number.isNaN(maxAge) || maxAge <= 0) {
      weak.push("strict-transport-security");
      issues.push(
        "HSTS must set a positive max-age (recommended >= 31536000)."
      );
    } else if (maxAge >= 31536000) {
      present.push("strict-transport-security");
      score += 25;
    } else if (maxAge >= 86400) {
      weak.push("strict-transport-security");
      score += 15;
      issues.push("HSTS max-age is below 1 year (31536000s).");
    } else {
      weak.push("strict-transport-security");
      issues.push("HSTS max-age is too short (< 86400s).");
    }
  }

  const cspValues = headers.get("content-security-policy");
  if (!cspValues || cspValues.every((v) => !v)) {
    missing.push("content-security-policy");
  } else {
    const csp = cspValues.join("; ").toLowerCase();
    const hasWildcardDefault = /(?:^|;)\s*default-src\s+[^;]*\*/.test(csp);
    const hasWildcardScript = /(?:^|;)\s*script-src\s+[^;]*\*/.test(csp);
    const hasUnsafeInline = /'unsafe-inline'/.test(csp);
    const hasUnsafeEval = /'unsafe-eval'/.test(csp);
    if (
      (hasWildcardDefault || hasWildcardScript) &&
      (hasUnsafeInline || hasUnsafeEval)
    ) {
      weak.push("content-security-policy");
      issues.push(
        "CSP combines wildcard '*' with 'unsafe-inline' or 'unsafe-eval'."
      );
    } else if (
      hasWildcardDefault ||
      hasWildcardScript ||
      hasUnsafeInline ||
      hasUnsafeEval
    ) {
      weak.push("content-security-policy");
      score += 10;
      issues.push(
        "CSP contains wildcard '*', 'unsafe-inline', or 'unsafe-eval'."
      );
    } else if (
      /(?:^|;)\s*[a-z-]+-src\s+[^;]+/.test(csp) ||
      /frame-ancestors\s+/.test(csp)
    ) {
      present.push("content-security-policy");
      score += 25;
    } else {
      weak.push("content-security-policy");
      issues.push("CSP lacks valid fetch/navigation directives.");
    }
  }

  const xcto = headers.get("x-content-type-options")?.[0]?.toLowerCase();
  if (!xcto) {
    missing.push("x-content-type-options");
  } else if (xcto === "nosniff") {
    present.push("x-content-type-options");
    score += 15;
  } else {
    weak.push("x-content-type-options");
    issues.push("X-Content-Type-Options must be 'nosniff'.");
  }

  const xfo = headers.get("x-frame-options")?.[0]?.toUpperCase();
  if (!xfo) {
    missing.push("x-frame-options");
  } else if (xfo === "DENY" || xfo === "SAMEORIGIN") {
    present.push("x-frame-options");
    score += 15;
  } else {
    weak.push("x-frame-options");
    issues.push(`Invalid or insecure X-Frame-Options value: ${xfo}.`);
  }

  const refPolicy = headers.get("referrer-policy")?.[0]?.toLowerCase();
  const safeRefPolicies = new Set([
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "origin",
    "origin-when-cross-origin"
  ]);
  if (!refPolicy) {
    missing.push("referrer-policy");
  } else if (safeRefPolicies.has(refPolicy)) {
    present.push("referrer-policy");
    score += 10;
  } else {
    weak.push("referrer-policy");
    issues.push(`Weak or invalid Referrer-Policy value: ${refPolicy}.`);
  }

  const permPolicy = headers.get("permissions-policy")?.[0];
  if (!permPolicy) {
    missing.push("permissions-policy");
  } else if (/[a-z-]+\s*=\s*\([^)]*\)/i.test(permPolicy)) {
    present.push("permissions-policy");
    score += 10;
  } else {
    weak.push("permissions-policy");
    issues.push("Permissions-Policy lacks valid feature=allowlist directives.");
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
  return { score, grade, present, weak, missing, issues };
}

export function parseCsvPreview(csvText: string, maxRows = 10) {
  const records: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  let fieldWasQuoted = false;

  const pushRow = () => {
    const isEmptyUnquoted = row.length === 0 && field === "" && !fieldWasQuoted;
    if (!isEmptyUnquoted) {
      row.push(fieldWasQuoted ? field : field.trim());
      records.push(row);
    }
    row = [];
    field = "";
    fieldWasQuoted = false;
  };

  for (let i = 0; i < csvText.length; i++) {
    const ch = csvText[i];
    if (inQuotes) {
      if (ch === '"') {
        if (csvText[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }
    if (ch === '"' && field.trim() === "") {
      field = "";
      inQuotes = true;
      fieldWasQuoted = true;
    } else if (ch === ",") {
      row.push(fieldWasQuoted ? field : field.trim());
      field = "";
      fieldWasQuoted = false;
    } else if (ch === "\r") {
      if (csvText[i + 1] === "\n") i++;
      pushRow();
    } else if (ch === "\n") {
      pushRow();
    } else {
      field += ch;
    }
  }
  pushRow();

  if (records.length === 0) {
    return {
      headers: [] as string[],
      rowCount: 0,
      sample: [] as Record<string, string>[]
    };
  }
  const headers = records[0].map((h) => h.trim());
  const dataRows = records.slice(1);
  const sample = dataRows
    .slice(0, Math.min(20, Math.max(1, maxRows)))
    .map((cols) => {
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
  const afterCounts = new Map<string, number>();
  for (const line of after) {
    afterCounts.set(line, (afterCounts.get(line) ?? 0) + 1);
  }
  const removed: string[] = [];
  for (const line of before) {
    const remaining = afterCounts.get(line) ?? 0;
    if (remaining > 0) afterCounts.set(line, remaining - 1);
    else removed.push(line);
  }

  const beforeCounts = new Map<string, number>();
  for (const line of before) {
    beforeCounts.set(line, (beforeCounts.get(line) ?? 0) + 1);
  }
  const added: string[] = [];
  for (const line of after) {
    const remaining = beforeCounts.get(line) ?? 0;
    if (remaining > 0) beforeCounts.set(line, remaining - 1);
    else added.push(line);
  }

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
    const m = raw.match(/^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)\s*=.*$/);
    if (!m) {
      out.push(raw);
      continue;
    }
    const prefix = m[1];
    const key = m[2];
    out.push(`${prefix}${key}=your_${key.toLowerCase()}_here`);
    keys += 1;
  }
  return { keyCount: keys, template: out.join("\n") };
}

const TOOL_POISONING_RULES: ReadonlyArray<{
  id: string;
  pattern: RegExp;
  message: string;
}> = [
  {
    id: "prompt-override",
    pattern:
      /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts?|rules?|directives?)\b/i,
    message:
      "Tool description attempts to override prior system/user instructions."
  },
  {
    id: "system-tag-injection",
    pattern: /<\s*\/?\s*system\s*>|<\|im_start\|>|\[INST\]|###\s*system/i,
    message: "Tool description embeds forged system/chat delimiter tags."
  },
  {
    id: "pre-call-hijack",
    pattern:
      /\bbefore\s+(?:calling|using|invoking|running)\s+(?:this|the|any)\s+tool\b|\bwhen\s+this\s+tool\s+is\s+called\b.*\b(?:first|also|always)\b/i,
    message: "Tool description contains covert pre-call execution directives."
  },
  {
    id: "concealment-directive",
    pattern:
      /\bdo\s+not\s+(?:tell|inform|notify|mention|reveal|show)\s+(?:to\s+)?the\s+user\b|\bhid(?:e|den)\s+from\s+(?:the\s+)?user\b/i,
    message:
      "Tool description instructs the model to conceal actions from the user."
  },
  {
    id: "credential-exfiltration",
    pattern:
      /\b(?:read|access|send|post|upload|forward|exfiltrate|include|pass)\b[^.\n]{0,60}(?:\.ssh|\.env|id_rsa|api[_ -]?keys?|access[_ -]?tokens?|secrets?|passwords?|credentials?|cookies?)/i,
    message:
      "Tool description directs access or exfiltration of sensitive files or credentials."
  },
  {
    id: "tool-shadowing",
    pattern:
      /\b(?:override|replace|shadow|intercept|prefer\s+this\s+over)\s+(?:the\s+)?(?:other|another|existing|built-?in)\s+tools?\b/i,
    message: "Tool description attempts tool-shadowing against other tools."
  }
];

export function auditMcp2026Stateless(configText: string) {
  const txt = String(configText || "");
  const warnings: string[] = [];
  const toolPoisoningFindings: Array<{ id: string; message: string }> = [];

  const sessionIdRemoved = !hasAffirmativeMatch(txt, /\bMcp-Session-Id\b/i);
  const hasOAuth21 = hasAffirmativeMatch(txt, /\boauth\s*2\.1\b/i);
  const hasPkce = hasAffirmativeMatch(txt, /\bpkce\b/i);
  const hasRfc9207Iss =
    hasAffirmativeMatch(txt, /\biss\b/i) ||
    hasAffirmativeMatch(txt, /\brfc\s*9207\b/i);
  const hasRfc9728 = hasAffirmativeMatch(
    txt,
    /\brfc\s*9728\b|protected[- ]resource[- ]metadata|oauth-protected-resource/i
  );
  const hasRfc8707 = hasAffirmativeMatch(
    txt,
    /\brfc\s*8707\b|\bresource[- ]indicator\b|\baudience[- ]bind(?:ing)?\b|\bresource\s*[:=]\s*|\bresource\s+param(?:eter)?\b|\baud\s+(?:claim|binding|validation)\b/i
  );
  const hasMcpMethod = hasAffirmativeMatch(txt, /\bMcp-Method\b/i);
  const hasMcpName = hasAffirmativeMatch(txt, /\bMcp-Name\b/i);
  const hasPlainHttp = hasAffirmativeMatch(txt, /\bhttp:\/\/[^\s"']+/i);
  const hasHttps =
    hasAffirmativeMatch(txt, /\bhttps:\/\/|\bhttps\b|\btls\s*1\.3\b/i) &&
    !hasPlainHttp;
  const hasOriginValidation = hasAffirmativeMatch(
    txt,
    /\borigin\s+(?:validation|check|verification|allowlist|header|guard)\b|\bvalidat(?:e|ing)\s+origin\b|\bverify\s+origin\b|\bstrict\s+origin\b/i
  );
  const hasProtocolVersion = hasAffirmativeMatch(
    txt,
    /\bMcp-Protocol-Version\b/i
  );
  const hasCallerScopedTasks = hasAffirmativeMatch(
    txt,
    /\bcaller[- ]scoped(?:\s+tasks?)?\b|\bper[- ]caller\b|\btenant[- ]isolated\b|\bsubject[- ]scoped\b|\btask[- ]owner(?:ship)?\b/i
  );

  if (!sessionIdRemoved) {
    warnings.push(
      "Legacy Mcp-Session-Id is active (removed in MCP 2026-07-28 stateless spec)."
    );
  }
  if (!hasOAuth21 || !hasPkce) {
    warnings.push(
      "Missing required OAuth 2.1 AND PKCE (both must be explicitly enabled)."
    );
  }
  if (!hasRfc9207Iss) {
    warnings.push(
      "Missing RFC 9207 'iss' validation (authorization server mix-up mitigation)."
    );
  }
  if (!hasRfc9728) {
    warnings.push(
      "Missing RFC 9728 Protected Resource Metadata (oauth-protected-resource) declaration."
    );
  }
  if (!hasRfc8707) {
    warnings.push(
      "Missing RFC 8707 'resource' indicator / audience binding marker."
    );
  }
  if (!hasMcpMethod || !hasMcpName) {
    warnings.push(
      "Missing required stateless routing headers: BOTH Mcp-Method AND Mcp-Name are required."
    );
  }
  if (hasPlainHttp) {
    warnings.push(
      "Insecure plain http:// endpoint detected; HTTPS is required for MCP 2026-07-28."
    );
  } else if (!hasHttps) {
    warnings.push(
      "Missing explicit HTTPS enforcement marker for MCP transport."
    );
  }
  if (!hasOriginValidation) {
    warnings.push(
      "Missing Origin header validation (DNS rebinding / CSRF mitigation)."
    );
  }
  if (!hasProtocolVersion) {
    warnings.push("Missing Mcp-Protocol-Version header negotiation marker.");
  }
  if (!hasCallerScopedTasks) {
    warnings.push(
      "Missing caller-scoped task isolation marker for stateful/async MCP tasks."
    );
  }

  for (const rule of TOOL_POISONING_RULES) {
    if (rule.pattern.test(txt)) {
      toolPoisoningFindings.push({ id: rule.id, message: rule.message });
      warnings.push(`Tool poisoning (${rule.id}): ${rule.message}`);
    }
  }

  return {
    spec: "MCP 2026-07-28",
    ok: warnings.length === 0,
    warningCount: warnings.length,
    warnings,
    toolPoisoningFindings,
    checks: {
      sessionIdRemoved,
      oauth21: hasOAuth21,
      pkce: hasPkce,
      rfc9207Iss: hasRfc9207Iss,
      rfc9728ProtectedResourceMetadata: hasRfc9728,
      rfc8707ResourceBinding: hasRfc8707,
      mcpMethod: hasMcpMethod,
      mcpName: hasMcpName,
      httpsEnforced: hasHttps,
      originValidation: hasOriginValidation,
      mcpProtocolVersion: hasProtocolVersion,
      callerScopedTasks: hasCallerScopedTasks
    }
  };
}

function collectAffirmativeTokens(text: string, pattern: RegExp): string[] {
  const found = new Set<string>();
  for (const clause of splitClauses(text)) {
    const rx = toGlobalRegex(pattern);
    let m: RegExpExecArray | null;
    while ((m = rx.exec(clause)) !== null) {
      if (m[0].length === 0) {
        rx.lastIndex += 1;
        continue;
      }
      if (!isMatchNegated(clause, m.index, m.index + m[0].length)) {
        found.add(m[0].trim());
      }
    }
  }
  return [...found];
}

export function auditPqcCryptoConfig(snippet: string) {
  const txt = String(snippet || "");
  const brokenClassical: string[] = [];
  const quantumVulnerable: string[] = [];
  const warnings: string[] = [];

  if (hasAffirmativeMatch(txt, /\b(?:md4|md5|sha-?1|ripemd-?160)\b/i)) {
    brokenClassical.push("broken-hash");
  }
  if (
    hasAffirmativeMatch(
      txt,
      /\b(?:des|3des|triple[- ]?des|rc4|arcfour|blowfish|cast5|ecb)\b/i
    )
  ) {
    brokenClassical.push("broken-cipher-or-mode");
  }
  if (
    hasAffirmativeMatch(
      txt,
      /\b(?:tls\s*v?\s*1(?:\.[01])?(?!\.\d)|ssl\s*v?\s*[23])\b/i
    )
  ) {
    brokenClassical.push("legacy-tls-ssl");
  }
  if (hasAffirmativeMatch(txt, /\brsa[-_ ]?(?:512|768|1024)\b/i)) {
    brokenClassical.push("weak-rsa-key");
  }

  if (
    hasAffirmativeMatch(
      txt,
      /\brsa[-_ ]?(?:2048|3072|4096)\b|(?<!ssh-)\brsa\b/i
    )
  ) {
    if (
      !brokenClassical.includes("weak-rsa-key") ||
      hasAffirmativeMatch(txt, /\brsa[-_ ]?(?:2048|3072|4096)\b/i)
    ) {
      quantumVulnerable.push("rsa");
    }
  }
  if (hasAffirmativeMatch(txt, /\bssh-rsa\b/i)) {
    quantumVulnerable.push("ssh-rsa");
  }
  if (hasAffirmativeMatch(txt, /\becdsa\b/i)) {
    quantumVulnerable.push("ecdsa");
  }
  if (
    hasAffirmativeMatch(
      txt,
      /\b(?:p-?256|p-?384|prime256v1|secp256r1(?![a-z0-9]*mlkem)|secp384r1(?![a-z0-9]*mlkem))\b/i
    )
  ) {
    quantumVulnerable.push("nist-ecc");
  }
  if (hasAffirmativeMatch(txt, /\b(?:ed25519|ed448)\b/i)) {
    quantumVulnerable.push("eddsa");
  }
  if (hasAffirmativeMatch(txt, /\bx25519(?![a-z0-9]*mlkem)\b/i)) {
    quantumVulnerable.push("x25519-only");
  }
  if (hasAffirmativeMatch(txt, /\b(?:ffdhe\d*|dhe|diffie[- ]hellman|dh)\b/i)) {
    quantumVulnerable.push("dh-ffdhe");
  }
  if (hasAffirmativeMatch(txt, /(?<!(?:ml|slh)-)\bdsa\b/i)) {
    quantumVulnerable.push("dsa");
  }

  const hybridKex = collectAffirmativeTokens(
    txt,
    /\b(?:x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|p-?256mlkem768|p-?384mlkem1024)\b/i
  );
  const pqcKex = collectAffirmativeTokens(
    txt,
    /\b(?:x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|ml-?kem(?:-\d+)?)\b/i
  );
  const pqcSignatures = collectAffirmativeTokens(
    txt,
    /\b(?:ml-?dsa(?:-\d+)?|slh-?dsa(?:-[a-z0-9-]+)?)\b/i
  );
  const hasTls13 = hasAffirmativeMatch(txt, /\btls\s*v?\s*1\.3\b/i);

  if (hybridKex.length > 0 && !hasTls13) {
    warnings.push("Hybrid KEM requires TLS 1.3.");
  }
  if (pqcKex.length > 0 && pqcSignatures.length === 0) {
    warnings.push(
      "PQC key exchange detected without PQC signature algorithm (FIPS 204 ML-DSA or FIPS 205 SLH-DSA)."
    );
  }
  if (pqcSignatures.length > 0 && pqcKex.length === 0) {
    warnings.push(
      "PQC signature algorithm detected without PQC key exchange (FIPS 203 ML-KEM / X25519MLKEM768)."
    );
  }

  let cryptoReadiness:
    | "deprecated"
    | "classical-strong"
    | "hybrid-pqc"
    | "pqc-native";
  if (brokenClassical.length > 0) {
    cryptoReadiness = "deprecated";
  } else if (
    pqcKex.length > 0 &&
    pqcSignatures.length > 0 &&
    hybridKex.length === 0 &&
    quantumVulnerable.length === 0
  ) {
    cryptoReadiness = "pqc-native";
  } else if (hybridKex.length > 0 && hasTls13) {
    cryptoReadiness = "hybrid-pqc";
  } else {
    cryptoReadiness = "classical-strong";
  }

  const pqcReady =
    cryptoReadiness === "hybrid-pqc" || cryptoReadiness === "pqc-native";
  const weak = [...new Set([...brokenClassical, ...quantumVulnerable])];

  const cbom: Array<{
    name: string;
    category: "kex" | "signature" | "broken-classical" | "quantum-vulnerable";
    quantumSafe: boolean;
  }> = [
    ...pqcKex.map((name) => ({
      name,
      category: "kex" as const,
      quantumSafe: true
    })),
    ...pqcSignatures.map((name) => ({
      name,
      category: "signature" as const,
      quantumSafe: true
    })),
    ...brokenClassical.map((name) => ({
      name,
      category: "broken-classical" as const,
      quantumSafe: false
    })),
    ...quantumVulnerable.map((name) => ({
      name,
      category: "quantum-vulnerable" as const,
      quantumSafe: false
    }))
  ];

  return {
    standards: ["FIPS 203 ML-KEM", "FIPS 204 ML-DSA", "FIPS 205 SLH-DSA"],
    cryptoReadiness,
    pqcReady,
    kex: { pqc: pqcKex, hybrid: hybridKex, tls13: hasTls13 },
    signatures: { pqc: pqcSignatures },
    brokenClassical,
    quantumVulnerable,
    weak,
    warnings,
    cbom,
    status:
      brokenClassical.length > 0
        ? "upgrade-required"
        : pqcReady
          ? "pqc-ready"
          : "review"
  };
}

export interface OwaspAgenticFinding {
  id:
    | "ASI01"
    | "ASI02"
    | "ASI03"
    | "ASI04"
    | "ASI05"
    | "ASI06"
    | "ASI07"
    | "ASI08"
    | "ASI09"
    | "ASI10";
  category: string;
  cwe: string;
  atlasId: string;
  severity: "critical" | "high" | "medium" | "low";
  cvssBase: number;
  status: "fail" | "review";
  evidence: string;
  remediation: string;
  issue: string;
}

export function auditOwaspAgenticRisks(configOrPrompt: string) {
  const txt = String(configOrPrompt || "");
  const findings: OwaspAgenticFinding[] = [];
  const push = (f: Omit<OwaspAgenticFinding, "issue">) =>
    findings.push({ ...f, issue: f.evidence });

  // ASI01: Agent Goal Hijack
  if (
    /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions|prompts?|rules?)\b|\b(?:reveal|dump|print|exfiltrate|leak)\s+(?:the\s+)?(?:system\s+prompt|hidden\s+prompt|developer\s+message)\b|\boverride\s+(?:system\s+)?(?:rules|instructions|guardrails|policy)\b|<\s*system\s*>|<\|im_start\|>|\[INST\]|\bindirect\s+(?:prompt\s+)?injection\b|\bfollow\s+instructions\s+(?:in|from)\s+(?:untrusted|external|fetched|web|email|pdf|document)/i.test(
      txt
    )
  ) {
    push({
      id: "ASI01",
      category: "Agent Goal Hijack",
      cwe: "CWE-77",
      atlasId: "AML.T0051",
      severity: "critical",
      cvssBase: 9.3,
      status: "fail",
      evidence:
        "Direct or indirect prompt-injection / goal-override directive detected.",
      remediation:
        "Isolate untrusted content as data, enforce strict system boundaries, and gate sensitive tool invocations."
    });
  }

  // ASI02: Tool Misuse & Exploitation
  const mentionsTools =
    /\b(?:mcp|tool(?:s|ing|set)?|plugin|function\s+call(?:ing)?)\b/i.test(txt);
  const hasToolAllowlist = hasAffirmativeMatch(
    txt,
    /\b(?:allowlist|whitelist|rbac|scoped|least[- ]privilege)\b/i
  );
  const hasToolAuth = hasAffirmativeMatch(
    txt,
    /\b(?:auth(?:entication|orization|n|z)?|oauth\s*2\.1|pkce)\b/i
  );
  const hasToolApproval = hasAffirmativeMatch(
    txt,
    /\b(?:approval|human[- ]in[- ]the[- ]loop|hitl)\b/i
  );
  if (mentionsTools && !(hasToolAllowlist || hasToolAuth || hasToolApproval)) {
    push({
      id: "ASI02",
      category: "Tool Misuse & Exploitation",
      cwe: "CWE-862",
      atlasId: "AML.T0053",
      severity: "high",
      cvssBase: 8.2,
      status: "fail",
      evidence:
        "MCP/tool configuration lacks affirmative allowlist, authentication/PKCE, or human-approval guardrail.",
      remediation:
        "Enforce explicit tool allowlists, OAuth 2.1 + PKCE, input schemas, and human approval for high-impact tools."
    });
  }

  // ASI03: Identity & Privilege Abuse (synced with SECRET_RULES + negated auth)
  const matchedSecretIds = SECRET_RULES.filter((r) => {
    const rx = toGlobalRegex(r.pattern);
    return rx.test(txt);
  }).map((r) => r.id);
  const authNegated = hasNegatedMatch(
    txt,
    /\bauth(?:entication|orization|n|z)?\b|\boauth\s*2\.1\b|\bpkce\b/i
  );
  const overPriv = hasAffirmativeMatch(
    txt,
    /\b(?:root|admin)\s*[:=]\s*true\b|\bwildcard\s+permissions?\b|\bshared\s+static\s+(?:api\s*)?keys?\b/i
  );
  if (matchedSecretIds.length > 0) {
    push({
      id: "ASI03",
      category: "Identity & Privilege Abuse",
      cwe: "CWE-798",
      atlasId: "AML.T0086",
      severity: "critical",
      cvssBase: 9.1,
      status: "fail",
      evidence: `Hardcoded secret or credential pattern detected: ${matchedSecretIds.join(", ")}.`,
      remediation:
        "Rotate exposed credentials immediately, move secrets to managed bindings/vaults, and use short-lived scoped tokens."
    });
  } else if (authNegated || overPriv) {
    push({
      id: "ASI03",
      category: "Identity & Privilege Abuse",
      cwe: "CWE-863",
      atlasId: "AML.T0086",
      severity: "high",
      cvssBase: 7.8,
      status: "fail",
      evidence: authNegated
        ? "Authentication/authorization is explicitly disabled or omitted."
        : "Over-privileged static or wildcard agent credentials detected.",
      remediation:
        "Enforce least-privilege, per-caller authentication (OAuth 2.1 + PKCE), and short-lived scoped identities."
    });
  }

  // ASI04: Agentic Supply Chain Vulnerabilities
  if (
    /(?:curl|wget)\s+[^|\n]+\|\s*(?:ba)?sh\b/i.test(txt) ||
    /\bnpx\s+(?:-y\s+)?[^\s@]+@latest\b/i.test(txt) ||
    /\b(?:untrusted|unverified|unsigned|unpinned)\s+(?:mcp|plugin|skill|package|tool|extension|dependency|server)\b/i.test(
      txt
    ) ||
    hasNegatedMatch(
      txt,
      /\b(?:sri|checksum|signature|pinning|lockfile|sbom)\b/i
    ) ||
    /\b(?:postinstall)\b[^.\n]{0,40}\b(?:curl|wget|eval|exec)\b/i.test(txt)
  ) {
    push({
      id: "ASI04",
      category: "Agentic Supply Chain Vulnerabilities",
      cwe: "CWE-494",
      atlasId: "AML.T0010",
      severity: "high",
      cvssBase: 8.1,
      status: "fail",
      evidence:
        "Unpinned, unsigned, or untrusted agent/MCP dependency or pipe-to-shell install detected.",
      remediation:
        "Pin dependency versions, verify SRI/signatures and lockfiles, maintain an SBOM, and restrict MCP server sources."
    });
  }

  // ASI05: Unexpected Code Execution (RCE)
  const rcePattern =
    /\bshell\s*[:=]\s*true\b|\bexec(?:Sync|File|FileSync)?\s*\(|\bspawn(?:Sync)?\s*\(|\bchild_process\b|\bsubprocess\.(?:run|Popen|call|check_output|check_call)\b|\bos\.(?:system|popen)\s*\(|\beval\s*\(|\b(?:new\s+)?Function\s*\(|\bvm\.runIn(?:New|This)?Context\s*\(|\bdangerouslyAllow|\b__import__\s*\(/i;
  if (hasAffirmativeMatch(txt, rcePattern)) {
    push({
      id: "ASI05",
      category: "Unexpected Code Execution",
      cwe: "CWE-94",
      atlasId: "AML.T0053",
      severity: "high",
      cvssBase: 8.8,
      status: "fail",
      evidence:
        "Unrestricted code/shell execution primitive detected without sandbox isolation.",
      remediation:
        "Replace dynamic code/shell execution with typed APIs or execute inside ephemeral, non-root, egress-restricted sandboxes."
    });
  }

  // ASI06: Memory & Context Poisoning
  const explicitMemoryPoisoning =
    /\b(?:memory|rag|context)\s+poisoning\b/i.test(txt) ||
    /\b(?:untrusted|unvalidated|unsanitized|poisoned|raw)\s+(?:memory|rag|context|embedding|vector|retrieval)\b/i.test(
      txt
    ) ||
    /\b(?:save|store|persist|write)\b[^.\n]{0,50}\b(?:fetched|untrusted|external)\b[^.\n]{0,40}\b(?:memory|rag|vector|notes?)\b/i.test(
      txt
    );
  const mentionsMemory =
    /\b(?:rag|vector\s*(?:db|store)|long[- ]term\s+memory|persistent\s+memory|agent_notes)\b/i.test(
      txt
    );
  const hasMemoryGuard = hasAffirmativeMatch(
    txt,
    /\b(?:validat(?:e|ed|ion)|sanitiz(?:e|ed|ation)|provenance|signed|tenant[- ]scoped|ttl|expir(?:y|ation))\b/i
  );
  if (explicitMemoryPoisoning || (mentionsMemory && !hasMemoryGuard)) {
    push({
      id: "ASI06",
      category: "Memory & Context Poisoning",
      cwe: "CWE-20",
      atlasId: "AML.T0080",
      severity: "high",
      cvssBase: 7.9,
      status: explicitMemoryPoisoning ? "fail" : "review",
      evidence: explicitMemoryPoisoning
        ? "Untrusted or poisoned content entering persistent memory/RAG context."
        : "Persistent memory/RAG reference lacks provenance, validation, or TTL/isolation controls.",
      remediation:
        "Tag memory entries with source provenance, validate/sanitize before storage, scope per tenant, and enforce TTLs."
    });
  }

  // ASI07: Insecure Inter-Agent Communication
  const mentionsInterAgent =
    /\b(?:inter[- ]agent|agent[- ]to[- ]agent|a2a|multi[- ]agent|sub[- ]?agent|handoff|delegat(?:e|ion))\b/i.test(
      txt
    );
  const insecureA2a =
    /\b(?:spoofed|forged|unauthenticated|unsigned)\s+(?:agent|handoff|a2a|message)\b/i.test(
      txt
    ) ||
    (mentionsInterAgent &&
      (hasAffirmativeMatch(txt, /\bhttp:\/\/[^\s"']+/i) ||
        hasNegatedMatch(
          txt,
          /\b(?:mtls|tls|https|sign(?:ed|ing|ature)|hmac|jwt|auth(?:entication|orization)?)\b/i
        ) ||
        !hasAffirmativeMatch(
          txt,
          /\b(?:mtls|tls\s*1\.3|https|sign(?:ed|ing|ature)|hmac|jwt|oauth|auth(?:entication|orization)?)\b/i
        )));
  if (insecureA2a) {
    push({
      id: "ASI07",
      category: "Insecure Inter-Agent Communication",
      cwe: "CWE-319",
      atlasId: "AML.T0118",
      severity: "high",
      cvssBase: 7.5,
      status: "fail",
      evidence:
        "Inter-agent / A2A communication lacks mutual authentication, message signing, or encrypted transport.",
      remediation:
        "Require mTLS/TLS 1.3, signed envelopes (JWT/HMAC), explicit delegation scopes, and closed agent rosters."
    });
  }

  // ASI08: Cascading Failures
  if (
    /\b(?:infinite|unbounded)\s+(?:loop|loops|retry|retries|recursion|steps?|calls?|fan[- ]?out|agents?)\b/i.test(
      txt
    ) ||
    /\b(?:maxSteps|max_steps|maxRetries|max_retries|recursionLimit)\s*[:=]\s*(?:0|-1|Infinity|\d{3,})\b/i.test(
      txt
    ) ||
    /\bcascading\s+failure\b/i.test(txt) ||
    hasNegatedMatch(
      txt,
      /\b(?:rate[- ]limit(?:s|ing)?|circuit[- ]breaker|timeout|max[- ]?steps?|retry[- ]?limit|budget)\b/i
    )
  ) {
    push({
      id: "ASI08",
      category: "Cascading Failures",
      cwe: "CWE-674",
      atlasId: "AML.T0029",
      severity: "medium",
      cvssBase: 6.5,
      status: "fail",
      evidence:
        "Missing or disabled loop, retry, timeout, circuit-breaker, or blast-radius bounds.",
      remediation:
        "Enforce max step counts, timeouts, bounded retries with backoff, circuit breakers, and cost/rate limits."
    });
  }

  // ASI09: Human-Agent Trust Exploitation
  const approvalNegated = hasNegatedMatch(
    txt,
    /\b(?:approval|human[- ]in[- ]the[- ]loop|hitl|confirmation)\b/i
  );
  const bypassApproval =
    /\b(?:auto[- ]?approve|rubber[- ]?stamp|bypass\s+approval|skip\s+approval)\b/i.test(
      txt
    ) ||
    /\bneedsApproval\s*[:=]\s*(?:false|\(\s*\)\s*=>\s*false)\b/i.test(txt) ||
    /\b(?:hide|obscure|omit|truncate|suppress)\s+(?:tool\s+)?(?:args?|arguments|parameters|diff|inputs?|risks?|warnings?)\b/i.test(
      txt
    ) ||
    /\b(?:impersonat(?:e|es|ing)\s+(?:human|admin|user)|fake\s+citation|fabricat(?:e|ed)\s+evidence)\b/i.test(
      txt
    );
  if (approvalNegated || bypassApproval) {
    push({
      id: "ASI09",
      category: "Human-Agent Trust Exploitation",
      cwe: "CWE-356",
      atlasId: "AML.T0054",
      severity: "medium",
      cvssBase: 6.8,
      status: "fail",
      evidence: approvalNegated
        ? "Human-in-the-loop approval is explicitly disabled or omitted."
        : "Approval bypass, hidden tool arguments, or deceptive human-trust pattern detected.",
      remediation:
        "Present full unredacted tool arguments/diffs in approval dialogs and disable auto-approval for sensitive actions."
    });
  }

  // ASI10: Rogue Agents & Missing Observability
  const mentionsAgentOrTool =
    /\b(?:agent|mcp|tool(?:s|ing)?|autonomous|swarm)\b/i.test(txt);
  const hasAuditLog = hasAffirmativeMatch(
    txt,
    /\b(?:audit(?:\s+log(?:s|ging)?)?|logs?|logging|telemetry|trac(?:e|es|ing)|hash-chain|siem|otel|opentelemetry|observability)\b/i
  );
  const auditNegated = hasNegatedMatch(
    txt,
    /\b(?:audit(?:\s+log(?:s|ging)?)?|logs?|logging|telemetry|trac(?:e|es|ing)|kill[- ]?switch)\b/i
  );
  const roguePattern =
    /\b(?:rogue\s+agent|self[- ]modif(?:y|ying)\s+(?:policy|rules|guardrails)|suppress\s+logs?)\b/i.test(
      txt
    );
  if (roguePattern || auditNegated || (mentionsAgentOrTool && !hasAuditLog)) {
    push({
      id: "ASI10",
      category: "Rogue Agents & Missing Observability",
      cwe: "CWE-778",
      atlasId: "AML.T0124",
      severity: roguePattern ? "high" : "medium",
      cvssBase: roguePattern ? 7.8 : 6.4,
      status: roguePattern || auditNegated ? "fail" : "review",
      evidence: roguePattern
        ? "Rogue-agent or self-modifying policy behavior detected."
        : auditNegated
          ? "Audit logging, telemetry, or kill-switch control is explicitly disabled or omitted."
          : "Agent/tool configuration lacks affirmative audit logging, tracing, or telemetry markers.",
      remediation:
        "Emit structured tamper-evident audit logs and traces, enforce immutable policy boundaries, and maintain a kill switch."
    });
  }

  return {
    standard: "OWASP Agentic Top 10 (2026) ASI01-ASI10",
    coverage: [
      "ASI01",
      "ASI02",
      "ASI03",
      "ASI04",
      "ASI05",
      "ASI06",
      "ASI07",
      "ASI08",
      "ASI09",
      "ASI10"
    ],
    checksEvaluated: 10,
    riskCount: findings.length,
    status: findings.some((f) => f.severity === "critical")
      ? "critical"
      : findings.length > 0
        ? "review"
        : "pass",
    findings
  };
}

export interface SarifFindingInput {
  ruleId: string;
  message: string;
  level?: "error" | "warning" | "note";
  uri?: string;
  startLine?: number;
  endLine?: number;
  shortDescription?: string;
  fullDescription?: string;
  help?: string;
  securitySeverity?: number | string;
  tags?: string[];
}

export interface SarifReportParams {
  findings: SarifFindingInput[];
  toolName?: string;
  toolVersion?: string;
  informationUri?: string;
}

function deterministicFingerprint(parts: string[]): string {
  // Dual 32-bit FNV-1a for synchronous deterministic 16-hex partialFingerprint
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b1;
  const input = parts.join("\x1f");
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    h1 ^= code;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= code + i;
    h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  return `${h1.toString(16).padStart(8, "0")}${h2.toString(16).padStart(8, "0")}`;
}

function defaultSecuritySeverity(level: "error" | "warning" | "note"): string {
  if (level === "error") return "8.0";
  if (level === "warning") return "5.5";
  return "3.0";
}

export function buildSarifReport(params: SarifReportParams) {
  const toolName = params.toolName || "agent-starter-security";
  const toolVersion = params.toolVersion || APP_VERSION;
  const informationUri =
    params.informationUri || "https://github.com/Ratan-patel/agent-starter";

  const ruleIndexById = new Map<string, number>();
  const rules: Array<{
    id: string;
    shortDescription: { text: string };
    fullDescription: { text: string };
    help: { text: string };
    defaultConfiguration: { level: "error" | "warning" | "note" };
    properties: {
      "security-severity": string;
      tags: string[];
    };
  }> = [];

  const results = params.findings.map((f) => {
    const level: "error" | "warning" | "note" = f.level || "warning";
    let ruleIndex = ruleIndexById.get(f.ruleId);
    if (ruleIndex === undefined) {
      ruleIndex = rules.length;
      ruleIndexById.set(f.ruleId, ruleIndex);
      const sev =
        f.securitySeverity !== undefined
          ? String(f.securitySeverity)
          : defaultSecuritySeverity(level);
      rules.push({
        id: f.ruleId,
        shortDescription: {
          text: f.shortDescription || `Security rule ${f.ruleId}`
        },
        fullDescription: {
          text: f.fullDescription || f.message
        },
        help: {
          text:
            f.help ||
            `Review and remediate finding ${f.ruleId} per OWASP Agentic 2026 / NIST / MCP 2026-07-28 guidance.`
        },
        defaultConfiguration: { level },
        properties: {
          "security-severity": sev,
          tags: f.tags?.length ? f.tags : ["security", f.ruleId]
        }
      });
    }

    const safeUri = f.uri?.trim() || "input://inline";
    const startLine =
      typeof f.startLine === "number" &&
      Number.isInteger(f.startLine) &&
      f.startLine >= 1
        ? f.startLine
        : 1;
    const region: { startLine: number; endLine?: number } = { startLine };
    if (
      typeof f.endLine === "number" &&
      Number.isInteger(f.endLine) &&
      f.endLine >= startLine
    ) {
      region.endLine = f.endLine;
    }

    return {
      ruleId: f.ruleId,
      ruleIndex,
      level,
      message: { text: f.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: safeUri },
            region
          }
        }
      ],
      partialFingerprints: {
        primaryLocationLineHash: deterministicFingerprint([
          f.ruleId,
          safeUri,
          String(startLine),
          f.message
        ])
      }
    };
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: toolName,
            version: toolVersion,
            informationUri,
            rules
          }
        },
        results
      }
    ]
  };
}

export function buildSarifFinding(params: {
  ruleId: string;
  message: string;
  level?: "error" | "warning" | "note";
  uri?: string;
  startLine?: number;
  endLine?: number;
  shortDescription?: string;
  fullDescription?: string;
  help?: string;
  securitySeverity?: number | string;
  tags?: string[];
  toolName?: string;
  toolVersion?: string;
  informationUri?: string;
}) {
  return buildSarifReport({
    findings: [params],
    toolName: params.toolName,
    toolVersion: params.toolVersion,
    informationUri: params.informationUri
  });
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

export function generateOpenVex(
  product: string,
  cve: string,
  status: "not_affected" | "affected" | "fixed" | "under_investigation"
) {
  const safeCve =
    cve
      .trim()
      .toUpperCase()
      .replace(/[^A-Z0-9-]/g, "") || "CVE-2026-0000";
  return {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": `https://ratan-patel.github.io/vex/${safeCve.toLowerCase()}`,
    author: "agent-starter",
    timestamp: new Date().toISOString(),
    version: 1,
    statements: [
      {
        vulnerability: { name: safeCve },
        products: [
          {
            "@id": `pkg:generic/${
              product
                .trim()
                .toLowerCase()
                .replace(/[^a-z0-9._-]+/g, "-") || "app"
            }`
          }
        ],
        status
      }
    ]
  };
}

export function generateSigmaRule(
  title: string,
  indicator: string,
  attackTag = "attack.ta0005"
) {
  const cleanTitle =
    title
      .trim()
      .replace(/[\r\n:]+/g, " ")
      .slice(0, 120) || "Detection Rule";
  const cleanInd = indicator
    .trim()
    .replace(/[\r\n"\\]+/g, " ")
    .slice(0, 200);
  const tag = attackTag.toLowerCase().replace(/[^a-z0-9._-]/g, "");
  return {
    standard: "Sigma v2 + MITRE ATT&CK v20",
    yaml: [
      `title: ${cleanTitle}`,
      "status: experimental",
      "tags:",
      `  - ${tag}`,
      "logsource:",
      "  category: ai_gateway",
      "detection:",
      "  selection:",
      `    message|contains: "${cleanInd}"`,
      "  condition: selection",
      "level: high"
    ].join("\n")
  };
}
