// Temporary eSSL ADMS receiver with a protected, 24-hour attendance view.
// Bind a KV namespace as ATTENDANCE and set DASHBOARD_PASSWORD as a secret.
// The request body is never written to logs. OPERLOG and other tables are not read.

const IST = "+05:30";
const RECORD_TTL_SECONDS = 24 * 60 * 60;
const DASHBOARD_LIMIT = 200;
const LIST_PAGE_SIZE = DASHBOARD_LIMIT;
const CHUNK = 500;

const text = (body, status = 200, headers = {}) => new Response(body, {
  status,
  headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", ...headers },
});

const json = (value, status = 200) => new Response(JSON.stringify(value), {
  status,
  headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
});

function basicAuth(request, env) {
  if (!env.DASHBOARD_PASSWORD) return { ok: false, missing: true };
  const expected = `Basic ${btoa(`viewer:${env.DASHBOARD_PASSWORD}`)}`;
  return { ok: request.headers.get("Authorization") === expected, missing: false };
}

function unauthorized() {
  return text("Sign in required", 401, { "WWW-Authenticate": 'Basic realm="eSSL attendance", charset="UTF-8"' });
}

async function punchKey(sn, punch) {
  const source = `${sn}\u0000${punch.emp_code}\u0000${punch.punched_at}\u0000${punch.state}`;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(source));
  const hash = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  const time = Date.parse(punch.punched_at);
  // Reverse the timestamp so KV's lexical ordering puts the newest punch first.
  return `punch:${String(9999999999999 - time).padStart(13, "0")}:${hash}`;
}

function dashboardHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>eSSL Attendance</title>
  <style>
    :root { color-scheme: light; font-family: Inter, Segoe UI, system-ui, sans-serif; }
    body { margin: 0; background: #f4f6fa; color: #172033; }
    main { max-width: 900px; margin: 40px auto; padding: 0 18px; }
    header { display:flex; align-items:center; justify-content:space-between; gap:16px; margin-bottom:20px; }
    h1 { margin:0; font-size:26px; }
    .sub { color:#667085; margin-top:6px; font-size:14px; }
    .bar { display:flex; gap:10px; align-items:center; }
    button { border:0; border-radius:9px; background:#1d4ed8; color:white; padding:10px 14px; font-weight:600; cursor:pointer; }
    .cards { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:14px; margin:18px 0; }
    .card,.tablewrap { background:white; border:1px solid #e5e9f0; border-radius:12px; box-shadow:0 2px 10px #1720330b; }
    .card { padding:17px 19px; }
    .label { color:#667085; font-size:13px; }
    .value { font-size:28px; font-weight:700; margin-top:5px; }
    .tablewrap { overflow:auto; }
    table { border-collapse:collapse; width:100%; min-width:540px; }
    th,td { text-align:left; padding:13px 16px; border-bottom:1px solid #edf0f5; }
    th { color:#667085; font-size:12px; text-transform:uppercase; letter-spacing:.04em; background:#fafbfc; }
    tr:last-child td { border-bottom:0; }
    .pill { display:inline-block; border-radius:999px; padding:4px 9px; font-size:12px; font-weight:700; }
    .entry { color:#067647; background:#ecfdf3; }
    .exit { color:#175cd3; background:#eff8ff; }
    .empty { padding:30px; text-align:center; color:#667085; }
    footer { color:#667085; font-size:12px; margin-top:14px; }
    @media(max-width:600px) { main{margin:24px auto}.cards{grid-template-columns:1fr}header{align-items:flex-start;flex-direction:column} }
  </style>
</head>
<body>
  <main>
    <header>
      <div><h1>eSSL Attendance</h1><div class="sub">Successful entry and exit punches received by the Worker</div></div>
      <div class="bar"><button id="refresh">Refresh</button></div>
    </header>
    <section class="cards">
      <div class="card"><div class="label">Entries in recent records</div><div class="value" id="entries">—</div></div>
      <div class="card"><div class="label">Exits in recent records</div><div class="value" id="exits">—</div></div>
    </section>
    <section class="tablewrap">
      <table><thead><tr><th>Employee ID</th><th>Event</th><th>Time</th></tr></thead><tbody id="rows"></tbody></table>
      <div id="empty" class="empty" hidden>No entry or exit punches received yet.</div>
    </section>
    <footer>Only entry and exit punches are shown. Device polling and biometric templates are excluded. Records expire automatically after 24 hours. Use Refresh to check for new punches.</footer>
  </main>
  <script>
    const rows = document.getElementById('rows');
    const empty = document.getElementById('empty');
    const fmt = value => new Intl.DateTimeFormat(undefined, { dateStyle:'medium', timeStyle:'medium' }).format(new Date(value));
    async function load() {
      try {
        const response = await fetch('/api/recent', { cache:'no-store', credentials:'same-origin' });
        if (!response.ok) throw new Error('Request failed: ' + response.status);
        const data = await response.json();
        document.getElementById('entries').textContent = data.records.filter(x => x.direction === 'Entry').length;
        document.getElementById('exits').textContent = data.records.filter(x => x.direction === 'Exit').length;
        rows.replaceChildren();
        empty.hidden = data.records.length !== 0;
        for (const record of data.records) {
          const tr = document.createElement('tr');
          const id = document.createElement('td'); id.textContent = record.emp_code;
          const event = document.createElement('td');
          const badge = document.createElement('span'); badge.className = 'pill ' + record.direction.toLowerCase(); badge.textContent = record.direction;
          event.appendChild(badge);
          const time = document.createElement('td'); time.textContent = fmt(record.punched_at);
          tr.append(id, event, time); rows.appendChild(tr);
        }
      } catch (error) {
        rows.replaceChildren(); empty.hidden = false; empty.textContent = 'Could not load attendance. Sign in again or refresh.';
      }
    }
    document.getElementById('refresh').addEventListener('click', load);
    load();
  </script>
</body>
</html>`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.toLowerCase().replace(/\.aspx$/, "");
    const sn = url.searchParams.get("SN");

    if (path === "/dashboard" || path === "/api/recent") {
      if (url.protocol !== "https:") {
        url.protocol = "https:";
        return Response.redirect(url.toString(), 301);
      }
      const auth = basicAuth(request, env);
      if (auth.missing) return text("Dashboard password is not configured", 503);
      if (!auth.ok) return unauthorized();

      if (path === "/dashboard") {
        return new Response(dashboardHtml(), {
          headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
        });
      }

      if (!env.ATTENDANCE) return text("Attendance storage is not configured", 503);
      const page = await env.ATTENDANCE.list({ prefix: "punch:", limit: LIST_PAGE_SIZE });
      const values = await Promise.all(page.keys.map((key) => env.ATTENDANCE.get(key.name, "json")));
      const records = values.filter(Boolean).sort((a, b) => b.punched_at.localeCompare(a.punched_at)).slice(0, DASHBOARD_LIMIT);
      return json({ records, expires_after_hours: 24 });
    }

    if (path === "/") return text("ADMS receiver online. Open /dashboard to view recent attendance.");
    if (path === "/health") return json({ status: "ONLINE", service: "eSSL ADMS receiver" });
    if (!path.startsWith("/iclock/")) return text("Not Found", 404);

    if (!env.DEVICE_SN || sn !== env.DEVICE_SN) return text("Forbidden", 403);

    if (path === "/iclock/cdata" && request.method === "GET") {
      return text(
        "GET OPTION FROM: " + sn +
        "\nStamp=9999\nOpStamp=9999\nErrorDelay=30\nDelay=10\nTransInterval=1" +
        "\nTransFlag=1111000000\nRealtime=1\nEncrypt=0\n"
      );
    }

    if (path === "/iclock/cdata" && request.method === "POST") {
      const table = url.searchParams.get("table");
      // Ignore non-attendance tables without reading them; OPERLOG can contain biometric data.
      if (table !== "ATTLOG") return text("OK");
      if (!env.ATTENDANCE) {
        console.log("attendance storage is not configured");
        return text("Storage not configured", 503);
      }

      const raw = await request.text();
      const punches = [];
      for (const line of raw.trim().split("\n")) {
        const [pin, time, rawState, rawVerify] = line.trim().split("\t");
        const state = Number(rawState);
        if (!pin || !time || (state !== 0 && state !== 1)) continue;
        const punchedAt = time.replace(" ", "T") + IST;
        if (!Number.isFinite(Date.parse(punchedAt))) continue;
        punches.push({
          emp_code: pin,
          punched_at: punchedAt,
          state,
          verify: Number(rawVerify),
          direction: state === 0 ? "Entry" : "Exit",
          received_at: new Date().toISOString(),
        });
      }

      try {
        for (let i = 0; i < punches.length; i += CHUNK) {
          const chunk = punches.slice(i, i + CHUNK);
          if (env.API_URL && env.API_KEY) {
            const response = await fetch(env.API_URL, {
              method: "POST",
              headers: { "Content-Type": "application/json", "x-api-key": env.API_KEY },
              body: JSON.stringify({ device_sn: sn, punches: chunk.map(({ direction, received_at, ...punch }) => punch) }),
            });
            if (!response.ok) {
              console.log("backend rejected attendance batch:", response.status);
              return text("Backend error", 502);
            }
          }
          for (const punch of chunk) {
            const key = await punchKey(sn, punch);
            await env.ATTENDANCE.put(key, JSON.stringify({ device_sn: sn, ...punch }), { expirationTtl: RECORD_TTL_SECONDS });
          }
        }
      } catch (error) {
        console.log("attendance storage/forwarding failed:", String(error));
        return text("Attendance processing failed", 503);
      }

      if (punches.length) console.log("attendance entries/exits stored:", punches.length);
      return text("OK");
    }

    if (path === "/iclock/getrequest" || path === "/iclock/devicecmd") return text("OK");
    return text("OK");
  },
};
