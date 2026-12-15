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
