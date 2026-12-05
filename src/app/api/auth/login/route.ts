import { NextResponse } from "next/server";
import { z } from "zod";
import {
  buildSessionCookieHeaderOptions,
  signSessionToken,
  verifyPassword,
} from "@/lib/auth";
import { validateEmailSyntax } from "@/lib/email-validation";
import { checkRateLimit, getClientIp } from "@/lib/security";
import { getState, recordAuditEvent } from "@/lib/store";

const LoginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
});

export async function POST(request: Request) {
  const ip = getClientIp(request);
  const rate = checkRateLimit(`login:${ip}`, 12, 5 * 60_000);
  if (!rate.allowed) {
    return NextResponse.json(
      { error: "Too many login attempts. Please retry shortly." },
      { status: 429, headers: { "Retry-After": String(rate.retryAfterSec) } }
    );
  }

  const body = await request.json().catch(() => null);
  const parsed = LoginSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Please enter a valid email and password." },
      { status: 400 }
    );
  }

  const emailCheck = validateEmailSyntax(parsed.data.email, { allowDemo: true });
  if (!emailCheck.ok) {
    return NextResponse.json({ error: emailCheck.reason }, { status: 400 });
  }
  const email = emailCheck.normalized;
  const state = getState();
  const user = state.users.find((u) => u.email.toLowerCase() === email);

  if (!user || !verifyPassword(parsed.data.password, user.passwordHash)) {
    if (user) {
      recordAuditEvent({
        ownerId: user.id,
        eventType: "LOGIN_FAILED",
        severity: "warn",
        actor: email,
        ipAddress: ip,
        detail: "Invalid password attempt rejected (constant-time scrypt verification).",
      });
    }
    return NextResponse.json(
      { error: "Invalid email or password." },
      { status: 401 }
    );
  }

  const token = signSessionToken({
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
  });

  recordAuditEvent({
    ownerId: user.id,
    eventType: "LOGIN_SUCCESS",
    severity: "info",
    actor: user.email,
    ipAddress: ip,
    detail: "Authenticated session issued (HMAC-SHA256 HttpOnly cookie).",
  });

  const response = NextResponse.json({
    ok: true,
    user: { id: user.id, email: user.email, name: user.name, role: user.role },
  });
  response.cookies.set({
    ...buildSessionCookieHeaderOptions(request),
    value: token,
  });
  return response;
}
