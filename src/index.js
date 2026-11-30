const encoder = new TextEncoder();

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(value)
  );

  return base64url(new Uint8Array(signature));
}

async function validSession(token, secret) {
  try {
    const [payload, signature] = token.split(".");
    if (!payload || !signature) return false;

    const expected = await sign(payload, secret);
    if (signature !== expected) return false;

    const data = JSON.parse(atob(
      payload.replace(/-/g, "+").replace(/_/g, "/")
    ));

    return data.exp > Date.now();
  } catch {
    return false;
  }
}

function loginPage(error = false) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>A Little Something for You</title>
<style>
*{box-sizing:border-box}
body{
  margin:0;min-height:100vh;display:flex;align-items:center;
  justify-content:center;padding:24px;
  background:radial-gradient(ellipse at bottom,#302044 0%,#100d20 70%);
  color:#fff4e8;font-family:Georgia,serif;text-align:center
}
.card{max-width:420px;width:100%;padding:42px 28px;
  border:1px solid #a56b76;border-radius:18px;
  background:rgba(30,20,42,.88);box-shadow:0 0 45px #0008}
.heart{font-size:38px;color:#e99aa5}
h1{font-weight:normal;font-size:29px;margin:18px 0}
p{line-height:1.7;color:#e8d6d5}
input{width:100%;padding:15px;border-radius:8px;
  border:1px solid #bd8791;background:#fffaf7;
  font-size:20px;text-align:center;letter-spacing:5px;margin:16px 0}
button{padding:14px 28px;border:0;border-radius:30px;
  background:#a94e68;color:white;font-size:16px;cursor:pointer}
.error{color:#ffb5bd;font-size:14px}
</style>
</head>
<body>
<main class="card">
<div class="heart">♥</div>
<h1>A little something for you...</h1>
<p>Some things are meant only for you.<br>
Enter your birthday to unlock this little world.</p>
<form method="POST" action="/unlock">
<input name="password" type="password" inputmode="numeric"
pattern="[0-9]{6}" maxlength="6" placeholder="DDMMYY"
aria-label="Birthday password" required autofocus>
<button type="submit">Unlock my surprise</button>
</form>
${error ? '<p class="error">That date didn’t open the envelope. Try again, my love.</p>' : ""}
</main>
</body>
</html>`;
}

function htmlResponse(html, status = 200, headers = {}) {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=UTF-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...headers
    }
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const cookie = request.headers.get("Cookie") || "";
    const token = cookie.match(/(?:^|;\s*)redthread_session=([^;]+)/)?.[1];

    const authenticated =
      token && await validSession(token, env.SESSION_SECRET);

    if (url.pathname === "/unlock" && request.method === "POST") {
      const form = await request.formData();
      const supplied = String(form.get("password") || "");
      const expected = String(env.BIRTHDAY_PASSWORD || "");

      if (supplied.length === 6 && supplied === expected) {
        const payload = base64url(
          encoder.encode(JSON.stringify({
            exp: Date.now() + 8 * 60 * 60 * 1000
          }))
        );
        const signature = await sign(payload, env.SESSION_SECRET);
        const session = `${payload}.${signature}`;

        return new Response(null, {
          status: 303,
          headers: {
            "Location": "/",
            "Set-Cookie": `redthread_session=${session}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`,
            "Cache-Control": "no-store"
          }
        });
      }

      return htmlResponse(loginPage(true), 401);
    }

    if (!authenticated) {
      return htmlResponse(loginPage());
    }

    return env.ASSETS.fetch(request);
  }
};
