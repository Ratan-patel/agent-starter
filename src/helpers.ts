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
  const host = parsed.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host === "0.0.0.0" ||
    host === "::1" ||
    host === "[::1]" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host)
  ) {
    return {
      ok: false,
      error: "Private, loopback, and metadata addresses are blocked."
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
