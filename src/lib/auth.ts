import crypto from "node:crypto";
import { cookies } from "next/headers";
import { safeEqual } from "./security";

export const SESSION_COOKIE_NAME = "cyberproxy_session";
const SESSION_TTL_SECONDS = 60 * 60 * 24; // 24 hours

export interface SessionPayload {
  sub: string;
  email: string;
  name: string;
  role: "admin" | "operator";
  iat: number;
  exp: number;
  jti: string;
}

declare global {
  var __cyberProxyEphemeralSecret: string | undefined;
}

function getSessionSecret(): string {
  if (process.env.CYBERPROXY_SESSION_SECRET?.trim()) {
    return process.env.CYBERPROXY_SESSION_SECRET.trim();
  }
  if (!globalThis.__cyberProxyEphemeralSecret) {
    // Deterministic per-build/process fallback when env var is unset in local dev
    const seed = `${process.cwd()}::cyberproxy-sentinel-2026`;
    globalThis.__cyberProxyEphemeralSecret = crypto
      .createHash("sha256")
      .update(seed)
      .digest("hex");
  }
  return globalThis.__cyberProxyEphemeralSecret;
}

/**
 * Hashes a password with scrypt + 16-byte random salt.
 */
export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

/**
 * Verifies a password against a stored `salt:hash` using constant-time comparison.
 */
export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(":");
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  const derivedHex = crypto.scryptSync(password, salt, 64).toString("hex");
  return safeEqual(derivedHex, expectedHex);
}

/**
 * Signs a stateless HMAC-SHA256 session token.
 */
export function signSessionToken(user: {
  id: string;
  email: string;
  name: string;
  role: "admin" | "operator";
}): string {
  const now = Math.floor(Date.now() / 1000);
  const payload: SessionPayload = {
    sub: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    iat: now,
    exp: now + SESSION_TTL_SECONDS,
    jti: crypto.randomBytes(8).toString("hex"),
  };
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto
    .createHmac("sha256", getSessionSecret())
    .update(encoded)
    .digest("base64url");
  return `${encoded}.${sig}`;
}

/**
 * Verifies a signed HMAC-SHA256 session token and enforces expiration.
 */
export function verifySessionToken(token: string | undefined | null): SessionPayload | null {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;

  const expectedSig = crypto
    .createHmac("sha256", getSessionSecret())
    .update(encoded)
    .digest("base64url");

  if (!safeEqual(sig, expectedSig)) return null;

  try {
    const parsed = JSON.parse(
      Buffer.from(encoded, "base64url").toString("utf8")
    ) as SessionPayload;
    const now = Math.floor(Date.now() / 1000);
    if (!parsed.sub || !parsed.email || typeof parsed.exp !== "number" || parsed.exp < now) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export async function getCurrentSession(): Promise<SessionPayload | null> {
  const cookieStore = await cookies();
  const token = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  return verifySessionToken(token);
}

export function isHttpsRequest(request?: Request): boolean {
  if (!request) return process.env.VERCEL === "1";
  const proto = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim();
  if (proto) return proto === "https";
  return request.url.startsWith("https://");
}

export function buildSessionCookieHeaderOptions(
  request?: Request,
  maxAge = SESSION_TTL_SECONDS
) {
  return {
    name: SESSION_COOKIE_NAME,
    httpOnly: true,
    sameSite: "lax" as const,
    secure: isHttpsRequest(request),
    path: "/",
    maxAge,
  };
}
