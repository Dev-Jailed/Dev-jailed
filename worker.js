
const GH_API = "https://api.github.com";

function base64url(input) {
  const bytes = input instanceof Uint8Array
    ? input
    : new TextEncoder().encode(input);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function derLength(n) {
  if (n < 128) return new Uint8Array([n]);
  const a = [];
  while (n > 0) {
    a.unshift(n & 255);
    n >>= 8;
  }
  return new Uint8Array([0x80 | a.length, ...a]);
}

function der(tag, content) {
  const len = derLength(content.length);
  const out = new Uint8Array(1 + len.length + content.length);
  out[0] = tag;
  out.set(len, 1);
  out.set(content, 1 + len.length);
  return out;
}

function concat(...arrays) {
  const out = new Uint8Array(arrays.reduce((n, a) => n + a.length, 0));
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function pemBytes(pem) {
  const body = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s/g, "");
  const binary = atob(body);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function pkcs8FromPem(pem) {
  const raw = pemBytes(pem);

  if (pem.includes("BEGIN PRIVATE KEY")) return raw;

  if (pem.includes("BEGIN RSA PRIVATE KEY")) {
    const algorithm = Uint8Array.from([
      0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,
      0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00
    ]);
    const version = Uint8Array.from([0x02,0x01,0x00]);
    const privateKey = der(0x04, raw);
    return der(0x30, concat(version, algorithm, privateKey));
  }

  throw new Error("Unsupported private key format");
}

async function createJwt(env) {
  const now = Math.floor(Date.now() / 1000);
  const header = base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const payload = base64url(JSON.stringify({
    iat: now - 60,
    exp: now + 540,
    iss: env.GITHUB_APP_ID
  }));

  const unsigned = `${header}.${payload}`;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8FromPem(env.GITHUB_PRIVATE_KEY),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(unsigned)
  );

  return `${unsigned}.${base64url(new Uint8Array(signature))}`;
}

async function githubRequest(path, token) {
  const response = await fetch(`${GH_API}${path}`, {
    headers: {
      "Authorization": `Bearer ${token}`,
      "Accept": "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "DevJailed-Builder"
    }
  });

  const data = await response.json();
  if (!response.ok) {
    throw new Error(`GitHub API ${response.status}: ${data.message || "Request failed"}`);
  }
  return data;
}

async function installationToken(env) {
  const jwt = await createJwt(env);

  const response = await fetch(
    `${GH_API}/app/installations/${env.GITHUB_INSTALLATION_ID}/access_tokens`,
    {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${jwt}`,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "DevJailed-Builder"
      }
    }
  );

  const data = await response.json();
  if (!response.ok) {
    throw new Error(`Installation token ${response.status}: ${data.message || "Failed"}`);
  }
  return data.token;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method !== "GET") {
      return Response.json({ error: "Method not allowed" }, { status: 405 });
    }

    if (url.pathname === "/health") {
      return Response.json({ status: "online", service: "DevJailed Builder" });
    }

    if (request.headers.get("Authorization") !== `Bearer ${env.BUILDER_API_SECRET}`) {
      return Response.json({ error: "Unauthorized" }, { status: 401 });
    }

    try {
      if (url.pathname === "/repo") {
        const token = await installationToken(env);
        const repo = await githubRequest(
          "/repos/Dev-Jailed/Dev-jailed",
          token
        );

        return Response.json({
          connected: true,
          repository: repo.full_name,
          default_branch: repo.default_branch,
          permissions: repo.permissions
        });
      }

      return Response.json({ error: "Not found" }, { status: 404 });
    } catch (error) {
      return Response.json({
        error: "GitHub connection failed",
        details: error.message
      }, { status: 502 });
    }
  }
};
