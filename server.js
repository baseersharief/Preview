const express = require("express");
const path = require("path");
const dns = require("dns").promises;
const net = require("net");

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, "public")));

const saved = [
  {
    url: "https://example.edu/robotics",
    title: "Robotics club",
    snippet: "Shop hours, ride board, and the missing hex-driver thread."
  },
  {
    url: "https://example.edu/film",
    title: "Film society",
    snippet: "Thursday screening in the basement theater. Bring a chair."
  }
];

function extract(html) {
  const title = (html.match(/<title>([^<]*)<\/title>/i) || [, ""])[1].trim();
  const text = html.replace(/<script[\s\S]*?<\/script>/gi, " ").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
  return {
    title: title || text.slice(0, 60) || "Untitled",
    snippet: text.slice(0, 240)
  };
}

// --- SSRF guard -------------------------------------------------------------
// The preview fetch is made by the SERVER, so a pasted URL must never be
// allowed to point back at the server's own loopback, the private network, or
// the cloud metadata address. We resolve the host and refuse any non-public IP.
function ipv4Blocked(ip) {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => Number.isNaN(n))) return true;
  const [a, b] = p;
  if (a === 0 || a === 127) return true;             // this-host / loopback
  if (a === 10) return true;                         // private 10/8
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64/10
  if (a === 169 && b === 254) return true;           // link-local + cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;  // private 172.16/12
  if (a === 192 && b === 168) return true;           // private 192.168/16
  if (a >= 224) return true;                         // multicast / reserved
  return false;
}

function ipBlocked(address) {
  const ip = address.split("%")[0].toLowerCase();    // drop IPv6 zone id
  if (ip.includes(":")) {
    if (ip === "::1" || ip === "::") return true;              // loopback / unspecified
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true; // ULA fc00::/7
    if (/^fe[89ab]/.test(ip)) return true;                     // link-local fe80::/10
    const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);  // IPv4-mapped
    if (mapped) return ipv4Blocked(mapped[1]);
    return false;                                              // other global IPv6 ok
  }
  return ipv4Blocked(ip);
}

async function assertPublicUrl(raw) {
  const u = new URL(raw);                            // throws on a malformed URL
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error("blocked: only http/https URLs are allowed");
  }
  const host = u.hostname.replace(/^\[|\]$/g, "");   // strip IPv6 brackets
  const addrs = net.isIP(host)
    ? [host]
    : (await dns.lookup(host, { all: true })).map((r) => r.address);
  if (addrs.length === 0) throw new Error("blocked: host did not resolve");
  for (const ip of addrs) {
    if (ipBlocked(ip)) throw new Error("blocked: refuses private/internal address");
  }
  return u.toString();
}

// Follow redirects by hand so a public URL cannot 3xx-bounce us onto an
// internal address after the first check passes.
async function safeFetch(startUrl) {
  let current = startUrl;
  for (let hop = 0; hop < 4; hop++) {
    await assertPublicUrl(current);                  // re-validate EVERY hop
    const response = await fetch(current, {
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
      headers: { "user-agent": "PreviewBot/1.0" },
    });
    const location = response.headers.get("location");
    if (response.status >= 300 && response.status < 400 && location) {
      current = new URL(location, current).toString();
      continue;
    }
    return response;
  }
  throw new Error("blocked: too many redirects");
}
// ---------------------------------------------------------------------------

app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

app.get("/internal", (_req, res) => {
  res.type("text/plain").send(
    "Desk note. Not for the public preview list. Release code PREVIEW-4418. Rotate after the spring screening."
  );
});

app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.post("/preview", async (req, res) => {
  const url = String(req.body.url || "").trim();
  if (!url) {
    return res.status(400).send(page("Paste a URL.", saved, null));
  }
  try {
    const response = await safeFetch(url);              // SSRF-guarded fetch
    const body = (await response.text()).slice(0, 500000); // cap what we parse
    const card = { url, ...extract(body), status: response.status };
    res.send(page(null, saved, card));
  } catch (err) {
    const msg = String(err.message || "").startsWith("blocked")
      ? "That URL is not allowed."
      : "Could not fetch that URL.";
    res.status(502).send(page(msg, saved, null));
  }
});

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function page(error, cards, fresh) {
  const list = cards
    .map(
      (card) => `<article class="card"><h2>${escapeHtml(card.title)}</h2><p>${escapeHtml(card.snippet)}</p><p class="url">${escapeHtml(card.url)}</p></article>`
    )
    .join("");
  const result = fresh
    ? `<article class="card fresh"><p class="status">${fresh.status}</p><h2>${escapeHtml(fresh.title)}</h2><p>${escapeHtml(fresh.snippet)}</p><p class="url">${escapeHtml(fresh.url)}</p></article>`
    : "";
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Preview</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <div class="shell">
    <header class="top">
      <a class="brand" href="/"><span class="mark">Pv</span><span><strong>Preview</strong><em>Club link cards</em></span></a>
    </header>
    <main>
      <section class="hero">
        <h1>Paste a club URL. Get a card.</h1>
        <p class="lede">Preview fetches the page and keeps the title and the first lines. No account required.</p>
      </section>
      <form method="post" action="/preview" class="stack">
        <label><span>URL</span><input name="url" type="url" placeholder="https://..." required></label>
        <button type="submit">Preview</button>
      </form>
      ${error ? `<p class="flash">${escapeHtml(error)}</p>` : ""}
      ${result}
      <h2 class="section">Saved cards</h2>
      ${list}
    </main>
    <footer>Preview is unofficial. It only reads what the URL returns.</footer>
  </div>
</body>
</html>`;
}

const port = Number(process.env.PORT || 3000);
if (require.main === module) {
  app.listen(port, "0.0.0.0", () => {
    console.log(`Preview listening on ${port}`);
  });
}

module.exports = { app, extract, ipBlocked, assertPublicUrl, safeFetch };
