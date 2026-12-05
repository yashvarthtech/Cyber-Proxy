const EMAIL_REGEX =
  /^[a-z0-9](?:[a-z0-9.!#$%&'*+/=?^_`{|}~-]{0,62}[a-z0-9])?@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

const TLD_REGEX = /^[a-z]{2,24}$/i;

const COMMON_DOMAIN_TYPOS: Record<string, string> = {
  "gmial.com": "gmail.com",
  "gmal.com": "gmail.com",
  "gmai.com": "gmail.com",
  "gamil.com": "gmail.com",
  "gmail.con": "gmail.com",
  "gmail.co": "gmail.com",
  "gnail.com": "gmail.com",
  "yaho.com": "yahoo.com",
  "yahoo.con": "yahoo.com",
  "yhoo.com": "yahoo.com",
  "hotmal.com": "hotmail.com",
  "hotmail.con": "hotmail.com",
  "hotmial.com": "hotmail.com",
  "outlok.com": "outlook.com",
  "outlook.con": "outlook.com",
  "iclod.com": "icloud.com",
  "protonmal.com": "protonmail.com",
};

const BLOCKED_DOMAINS = new Set([
  "example.com",
  "example.org",
  "example.net",
  "test.com",
  "test.org",
  "fake.com",
  "asdf.com",
  "abc.com",
  "xyz.com",
  "none.com",
  "null.com",
  "invalid.com",
  "localhost.com",
  "mailinator.com",
  "tempmail.com",
  "temp-mail.org",
  "10minutemail.com",
  "guerrillamail.com",
  "sharklasers.com",
  "yopmail.com",
  "trashmail.com",
  "throwawaymail.com",
  "getnada.com",
  "dispostable.com",
]);

export const DEMO_EMAILS = new Set([
  "alex@cyberproxy.dev",
  "sarah@acme-ops.io",
]);

export type EmailValidationResult =
  | { ok: true; normalized: string; domain: string }
  | { ok: false; reason: string };

/**
 * Validates email syntax, TLD, typo domains, and disposable/fake domains.
 */
export function validateEmailSyntax(
  rawEmail: string,
  options: { allowDemo?: boolean } = {}
): EmailValidationResult {
  const trimmed = rawEmail.trim().toLowerCase();
  if (!trimmed) {
    return { ok: false, reason: "Email address is required." };
  }
  if (trimmed.length > 150) {
    return { ok: false, reason: "Email address is too long." };
  }

  if (options.allowDemo && DEMO_EMAILS.has(trimmed)) {
    return { ok: true, normalized: trimmed, domain: trimmed.split("@")[1] };
  }

  if (/\s/.test(trimmed) || trimmed.includes("..")) {
    return {
      ok: false,
      reason: "Invalid email format: spaces or consecutive dots are not allowed.",
    };
  }

  if (!EMAIL_REGEX.test(trimmed)) {
    return {
      ok: false,
      reason: "Please enter a valid email address (e.g. name@company.com).",
    };
  }

  const [localPart, domain] = trimmed.split("@");
  if (!localPart || !domain || localPart.length > 64) {
    return { ok: false, reason: "Invalid email local part or domain." };
  }

  const domainParts = domain.split(".");
  const tld = domainParts[domainParts.length - 1] ?? "";
  if (!TLD_REGEX.test(tld)) {
    return {
      ok: false,
      reason: `Invalid email domain extension ".${tld}". Use a real domain like .com, .org, or .io.`,
    };
  }

  if (COMMON_DOMAIN_TYPOS[domain]) {
    return {
      ok: false,
      reason: `Did you mean "${localPart}@${COMMON_DOMAIN_TYPOS[domain]}"? Please check the domain spelling.`,
    };
  }

  if (BLOCKED_DOMAINS.has(domain)) {
    return {
      ok: false,
      reason: `Disposable or placeholder email domain "${domain}" is not allowed. Please use a real email address.`,
    };
  }

  // Reject single-character domain names like a@b.com
  const sld = domainParts[domainParts.length - 2] ?? "";
  if (sld.length < 2) {
    return {
      ok: false,
      reason: `Email domain "${domain}" appears invalid. Please enter a real email provider or company domain.`,
    };
  }

  return { ok: true, normalized: trimmed, domain };
}
