// Protects the whole site with HTTP Basic Authentication.
// Credentials come from the BASIC_AUTH_CREDENTIALS environment variable,
// formatted like a Netlify `Basic-Auth` header value:
//   "user:password" or several pairs separated by spaces "user1:pass1 user2:pass2"

const unauthorized = () =>
  new Response("Accès protégé : identifiant et mot de passe requis.", {
    status: 401,
    headers: {
      "WWW-Authenticate": 'Basic realm="Site protege", charset="UTF-8"',
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });

const safeEqual = (a: string, b: string) => {
  const enc = new TextEncoder();
  const x = enc.encode(a);
  const y = enc.encode(b);
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  }
  return diff === 0;
};

export default async (req: Request) => {
  const allowed = (Netlify.env.get("BASIC_AUTH_CREDENTIALS") ?? "")
    .split(/\s+/)
    .filter((pair) => pair.includes(":"));

  // Fail closed: if no credentials are configured, nobody gets in.
  if (allowed.length === 0) return unauthorized();

  const header = req.headers.get("authorization") ?? "";
  const [scheme, encoded] = header.split(" ");
  if (scheme?.toLowerCase() !== "basic" || !encoded) return unauthorized();

  let supplied = "";
  try {
    const bytes = Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0));
    supplied = new TextDecoder().decode(bytes);
  } catch {
    return unauthorized();
  }

  let ok = false;
  for (const pair of allowed) {
    if (safeEqual(pair, supplied)) ok = true;
  }
  if (!ok) return unauthorized();

  // Authenticated: continue to the requested page.
  return;
};

export const config = {
  path: "/*",
};
