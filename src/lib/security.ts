import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import { validateEmailSyntax, type EmailValidationResult } from "./email-validation";

/**
 * Redacts sensitive tokens, API keys, and credentials from logs/prompts/errors.
 */
export function redactSecrets(input: string): string {
  if (!input) return input;
  return input
    .replace(/Bearer\s+[A-Za-z0-9._\-]+/gi, "Bearer [REDACTED]")
    .replace(/cp_live_[a-f0-9]+/gi, "cp_live_[REDACTED]")
    .replace(/AIza[0-9A-Za-z\-_]{20,}/g, "AIza[REDACTED]")
    .replace(/(password|secret|token|apiKey|api_key)\s*[:=]\s*["']?[^"'\s,}]+/gi, "$1=[REDACTED]");
}

/**
 * Timing-safe string comparison to defeat timing side-channel attacks on API keys & HMACs.
 */
export function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    // Perform dummy comparison to keep timing constant
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Checks whether an IPv4/IPv6 address belongs to private, loopback, link-local,
 * metadata, or reserved ranges that must never be reachable via SSRF.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  const normalized = ip.replace(/^::ffff:/i, "");
  if (net.isIPv4(normalized)) {
    const parts = normalized.split(".").map(Number);
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & AWS/GCP metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a >= 224) return true; // multicast / reserved
    return false;
  }

  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === "::" || lower === "::1") return true;
    if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // ULA fc00::/7
    if (lower.startsWith("fe80")) return true; // link-local
    return false;
  }

  return true;
}

const BLOCKED_PORTS = new Set([21, 22, 23, 25, 53, 110, 143, 445, 1433, 1521, 3306, 3389, 5432, 6379, 9200, 11211, 27017]);

/**
 * Validates target URLs & webhook URLs against SSRF, dangerous schemes,
 * embedded credentials, internal hostnames, and private/metadata IPs.
 */
export async function validateSafeTargetUrl(
  rawUrl: string,
  options: { allowSandboxPath?: boolean } = {}
): Promise<{ ok: true; normalizedUrl: string } | { ok: false; reason: string }> {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { ok: false, reason: "URL cannot be empty" };
  }

  if (options.allowSandboxPath && /^\/api\/sandbox\/[a-z0-9-]+$/.test(trimmed)) {
    return { ok: true, normalizedUrl: trimmed };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: "Malformed URL format" };
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, reason: `Blocked unsafe protocol "${parsed.protocol}"` };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, reason: "URLs with embedded credentials are prohibited" };
  }

  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535 || BLOCKED_PORTS.has(portNum)) {
      return { ok: false, reason: `Blocked restricted port ${parsed.port}` };
    }
  }

  const host = parsed.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.google.internal"
  ) {
    return { ok: false, reason: `SSRF blocked internal hostname "${host}"` };
  }

  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      return { ok: false, reason: `SSRF blocked private/reserved IP "${host}"` };
    }
    return { ok: true, normalizedUrl: parsed.toString() };
  }

  // DNS pre-flight resolution to defend against DNS rebinding to internal IPs
  try {
    const records = await dns.lookup(host, { all: true });
    if (records.length === 0) {
      return { ok: false, reason: `Unable to resolve host "${host}"` };
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        return {
          ok: false,
          reason: `SSRF blocked DNS resolution to private/reserved IP (${rec.address})`,
        };
      }
    }
  } catch {
    // If offline or unresolvable DNS, fail closed for external targets
    return { ok: false, reason: `DNS resolution failed for external host "${host}"` };
  }

  return { ok: true, normalizedUrl: parsed.toString() };
}

/**
 * In-memory sliding-window rate limiter keyed by client IP / user / API key.
 */
interface RateBucket {
  timestamps: number[];
}

declare global {
  var __cyberProxyRateLimits: Map<string, RateBucket> | undefined;
}

function getRateLimitMap(): Map<string, RateBucket> {
  if (!globalThis.__cyberProxyRateLimits) {
    globalThis.__cyberProxyRateLimits = new Map<string, RateBucket>();
  }
  return globalThis.__cyberProxyRateLimits;
}

export function checkRateLimit(
  key: string,
  maxRequests: number,
  windowMs: number
): { allowed: boolean; remaining: number; retryAfterSec: number } {
  const map = getRateLimitMap();
  const now = Date.now();
  const cutoff = now - windowMs;
  const bucket = map.get(key) ?? { timestamps: [] };
  bucket.timestamps = bucket.timestamps.filter((t) => t > cutoff);

  if (bucket.timestamps.length >= maxRequests) {
    const oldest = bucket.timestamps[0] ?? now;
    const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
    map.set(key, bucket);
    return { allowed: false, remaining: 0, retryAfterSec };
  }

  bucket.timestamps.push(now);
  map.set(key, bucket);

  // Bounded map eviction
  if (map.size > 2000) {
    const firstKey = map.keys().next().value;
    if (firstKey) map.delete(firstKey);
  }

  return {
    allowed: true,
    remaining: Math.max(0, maxRequests - bucket.timestamps.length),
    retryAfterSec: 0,
  };
}

export function getClientIp(request: Request): string {
  const xff = request.headers.get("x-forwarded-for");
  if (xff) return xff.split(",")[0].trim();
  return request.headers.get("x-real-ip")?.trim() || "127.0.0.1";
}

/**
 * Performs strict email syntax validation PLUS live DNS MX record verification
 * to ensure the email domain actually exists and can receive mail.
 */
export async function validateEmailWithMx(
  rawEmail: string,
  options: { allowDemo?: boolean } = {}
): Promise<EmailValidationResult> {
  const syntax = validateEmailSyntax(rawEmail, options);
  if (!syntax.ok) return syntax;

  if (options.allowDemo && (syntax.normalized === "alex@cyberproxy.dev" || syntax.normalized === "sarah@acme-ops.io")) {
    return syntax;
  }

  try {
    const mxRecords = await Promise.race([
      dns.resolveMx(syntax.domain),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(Object.assign(new Error("DNS_TIMEOUT"), { code: "ETIMEOUT" })), 3500)
      ),
    ]);

    const validMx = mxRecords.filter(
      (r) => r.exchange && r.exchange.trim() !== "" && r.exchange !== "."
    );
    if (validMx.length === 0) {
      return {
        ok: false,
        reason: `Email domain "${syntax.domain}" has no valid mail servers (MX records). Please use a real email address.`,
      };
    }
    return syntax;
  } catch (err) {
    const code = (err as { code?: string })?.code ?? "";
    if (
      code === "ENOTFOUND" ||
      code === "ENODATA" ||
      code === "NXDOMAIN" ||
      code === "NOTFOUND"
    ) {
      return {
        ok: false,
        reason: `Email domain "${syntax.domain}" does not exist or cannot receive email.`,
      };
    }
    // Fail closed on DNS lookup failures when online; allow only if syntax passed and DNS is unreachable
    return {
      ok: false,
      reason: `Could not verify mail domain "${syntax.domain}". Please enter a valid, reachable email domain (e.g. gmail.com, outlook.com, or your company domain).`,
    };
  }
}
