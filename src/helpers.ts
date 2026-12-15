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
