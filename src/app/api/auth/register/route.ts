import { NextResponse } from "next/server";
import { z } from "zod";
import {
  buildSessionCookieHeaderOptions,
  hashPassword,
  signSessionToken,
} from "@/lib/auth";
import { checkRateLimit, getClientIp, validateEmailWithMx } from "@/lib/security";
import {
  ensureUserWorkspace,
  generateId,
  getState,
  recordAuditEvent,
  saveState,
} from "@/lib/store";
import type { UserAccount } from "@/lib/types";

const RegisterSchema = z.object({
  name: z.string().min(2).max(60),
  email: z.string().email().max(120),
  password: z
    .string()
    .min(8, "Password must be at least 8 characters")
    .max(128),
});

export async function POST(request: Request) {
  const ip = getClientIp(request);
  const rate = checkRateLimit(`register:${ip}`, 8, 15 * 60_000);
  if (!rate.allowed) {
    return NextResponse.json(
      { error: "Too many registrations from this IP. Try again later." },
      { status: 429, headers: { "Retry-After": String(rate.retryAfterSec) } }
    );
  }

  const body = await request.json().catch(() => null);
  const parsed = RegisterSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: parsed.error.issues[0]?.message ?? "Invalid registration details." },
      { status: 400 }
    );
  }

  const emailCheck = await validateEmailWithMx(parsed.data.email);
  if (!emailCheck.ok) {
    return NextResponse.json({ error: emailCheck.reason }, { status: 400 });
  }
  const email = emailCheck.normalized;
  const state = getState();
  if (state.users.some((u) => u.email.toLowerCase() === email)) {
    return NextResponse.json(
      { error: "An account with this email already exists." },
      { status: 409 }
    );
  }

  const user: UserAccount = {
    id: generateId("user"),
    email,
    name: parsed.data.name.trim(),
    role: "operator",
    passwordHash: hashPassword(parsed.data.password),
    createdAt: new Date().toISOString(),
  };

  state.users.push(user);
  saveState(state);

  const token = signSessionToken({
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
  });

  ensureUserWorkspace({
    sub: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 3600,
    jti: "init",
  });

  recordAuditEvent({
    ownerId: user.id,
    eventType: "ACCOUNT_CREATED",
    severity: "info",
    actor: user.email,
    ipAddress: ip,
    detail: "New tenant account provisioned with isolated websites and starter sandbox.",
  });

  const response = NextResponse.json(
    {
      ok: true,
      user: { id: user.id, email: user.email, name: user.name, role: user.role },
    },
    { status: 201 }
  );
  response.cookies.set({
    ...buildSessionCookieHeaderOptions(request),
    value: token,
  });
  return response;
}
