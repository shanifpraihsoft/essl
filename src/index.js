// eSSL ADMS test receiver and attendance dashboard.
// ATTENDANCE stores the directory and punches. The Worker never sends a delete command.
// ATTLOG uploads are saved locally but deliberately answered with HTTP 503 so the
// terminal does not treat them as acknowledged and can retain/retry its own records.

const IST = "+05:30";
const PAGE_SIZE = 100;
const USER_LIST_LIMIT = 10000;
const CHUNK = 250;
const recentPunchKeys = new Set();
let commandIndexRetryAt = 0;

const STATUS_NAMES = {
  0: "Entry",
  1: "Exit",
  2: "Break out",
  3: "Break in",
  4: "Overtime in",
  5: "Overtime out",
};

const VERIFY_NAMES = {
  0: "Password / PIN",
  1: "Fingerprint",
  2: "Card",
  3: "Password / PIN",
  4: "Card",
  5: "Fingerprint + card",
  6: "Fingerprint + password",
  7: "Card + password",
  8: "Card + fingerprint + password",
  9: "Other",
  15: "Face",
  25: "Palm",
};

const USER_METHODS = ["PIN / password", "Fingerprint", "Card", "Face", "Other"];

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

function sameOriginJson(request, url) {
  return request.headers.get("Origin") === url.origin &&
    (request.headers.get("Content-Type") || "").toLowerCase().startsWith("application/json");
}

function userKey(pin) {
  return `user:${encodeURIComponent(pin)}`;
}

const relayBuffer = new Map();

function commandKey(id) {
  return `command:${String(id).padStart(12, "0")}`;
}

async function punchKey(sn, punch) {
  const source = `${sn}\u0000${punch.emp_code}\u0000${punch.punched_at}\u0000${punch.state}\u0000${punch.verify}`;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(source));
  const hash = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  const timestamp = Date.parse(punch.punched_at);
  // KV lists keys lexically; reversing time puts recent punches first.
  return `punch:${String(9999999999999 - timestamp).padStart(13, "0")}:${hash}`;
}

function statusName(state) {
  return Object.hasOwn(STATUS_NAMES, state) ? STATUS_NAMES[state] : `Other (${state ?? "unknown"})`;
}

function verifyName(verify) {
  return Object.hasOwn(VERIFY_NAMES, verify) ? VERIFY_NAMES[verify] : `Other (${verify ?? "unknown"})`;
}

function parsePunches(raw) {
  const punches = [];
  for (const line of raw.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const [pin, rawTime, rawState, rawVerify, rawWorkCode] = line.trim().split("\t");
    if (!pin || !rawTime) continue;
    const punchedAt = rawTime.includes("T") ? rawTime : `${rawTime.replace(" ", "T")}${IST}`;
    if (!Number.isFinite(Date.parse(punchedAt))) continue;
    const state = rawState === undefined || rawState === "" ? null : Number(rawState);
    const verify = rawVerify === undefined || rawVerify === "" ? null : Number(rawVerify);
    punches.push({
      emp_code: pin,
      punched_at: punchedAt,
      state: Number.isFinite(state) ? state : null,
      status: statusName(Number.isFinite(state) ? state : null),
      verify: Number.isFinite(verify) ? verify : null,
      method: verifyName(Number.isFinite(verify) ? verify : null),
      work_code: rawWorkCode || "",
      received_at: new Date().toISOString(),
    });
  }
  return punches;
}

async function listAllKeys(kv, prefix, max = 10000) {
  const names = [];
  let cursor;
  do {
    const page = await kv.list({ prefix, limit: 1000, ...(cursor ? { cursor } : {}) });
    names.push(...page.keys.map((key) => key.name));
    if (page.list_complete || !page.cursor || names.length >= max) break;
    cursor = page.cursor;
  } while (cursor);
  return names.slice(0, max);
}

async function getUsers(kv) {
  const names = await listAllKeys(kv, "user:", USER_LIST_LIMIT);
  const users = (await Promise.all(names.map((name) => kv.get(name, "json"))))
    .filter(Boolean)
    .map(user => ({
      ...user,
      device_pin: user.device_pin || user.pin || "",
      employee_id: user.employee_id || "",
      name: user.name || "",
      methods: Array.isArray(user.methods) ? user.methods : [],
      card_present: Boolean(user.card_present),
      sync_status: user.sync_status || "directory only",
    }));
  return users.sort((a, b) => a.device_pin.localeCompare(b.device_pin, undefined, { numeric: true }));
}

async function nextCommandId(kv) {
  const last = Number.parseInt(await kv.get("meta:command-sequence") || "0", 10) || 0;
  const next = last + 1;
  await kv.put("meta:command-sequence", String(next));
  return next;
}

async function queueCommand(env, action, command, devicePin = "") {
  const id = await nextCommandId(env.ATTENDANCE);
  const item = { id, device_sn: env.DEVICE_SN, action, device_pin: devicePin, command, status: "queued", created_at: new Date().toISOString() };
  await env.ATTENDANCE.put(commandKey(id), JSON.stringify(item));
  await enqueueCommandPointer(env.ATTENDANCE, item);
  return item;
}

// Keep command polling on direct KV gets. Listing every command on each device
// poll quickly exhausts the Free plan's daily KV list quota.
async function enqueueCommandPointer(kv, item) {
  const headKey = "meta:command-head";
  const tailKey = "meta:command-tail";
  const tailId = await kv.get(tailKey);
  if (!tailId) {
    await kv.put(headKey, String(item.id));
    await kv.put(tailKey, String(item.id));
    return;
  }
  const tailName = commandKey(tailId);
  const tail = await kv.get(tailName, "json");
  if (tail && !tail.next_command_id) {
    await kv.put(tailName, JSON.stringify({ ...tail, next_command_id: item.id }));
    await kv.put(tailKey, String(item.id));
  } else {
    // Recover a stale pointer without scanning the namespace.
    await kv.put(headKey, String(item.id));
    await kv.put(tailKey, String(item.id));
  }
}

function commandField(value) {
  return String(value ?? "").replace(/[\t\r\n\u0000-\u001f]/g, " ").trim();
}

function parseUserInfo(raw) {
  const users = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || !/^(USER\s+|PIN=)/i.test(trimmed)) continue;
    const fields = {};
    for (const part of trimmed.replace(/^USER\s+/i, "").split("\t")) {
      const split = part.indexOf("=");
      if (split > 0) fields[part.slice(0, split).trim().toUpperCase()] = part.slice(split + 1).trim();
    }
    const devicePin = trimmed.match(/\bPIN=([^\s\t]+)/i)?.[1] || fields.PIN;
    if (!devicePin) continue;
    const nameMatch = trimmed.match(/\bName=(.*?)(?=\s+(?:Pri|Privilege|Passwd|Card|Grp|TZ|Verify)=|$)/i);
    const cardValue = fields.CARD || trimmed.match(/\bCard=([^\s\t]*)/i)?.[1] || "";
    users.push({ device_pin: devicePin, name: nameMatch?.[1]?.trim() || fields.NAME || "", card_present: Boolean(cardValue), methods: [] });
  }
  return users;
}

async function importDeviceUsers(kv, deviceUsers) {
  let changed = 0;
  for (const deviceUser of deviceUsers) {
    const key = userKey(deviceUser.device_pin);
    const old = await kv.get(key, "json");
    const next = {
      employee_id: old?.employee_id || "",
      device_pin: deviceUser.device_pin,
      name: deviceUser.name || old?.name || "",
      methods: old?.methods || [],
      card_present: deviceUser.card_present || old?.card_present || false,
      sync_status: old?.sync_status || "on device",
      created_at: old?.created_at || new Date().toISOString(),
      updated_at: old?.updated_at || new Date().toISOString(),
    };
    const same = old && old.employee_id === next.employee_id && old.device_pin === next.device_pin &&
      old.name === next.name && Boolean(old.card_present) === next.card_present &&
      old.sync_status === next.sync_status && JSON.stringify(old.methods || []) === JSON.stringify(next.methods);
    if (same) continue;
    next.updated_at = new Date().toISOString();
    await kv.put(key, JSON.stringify(next));
    changed++;
  }
  return changed;
}

async function pendingDeviceCommand(kv, serial) {
  let headId = await kv.get("meta:command-head");
  if (!headId && await kv.get("meta:command-index-ready") !== "1" && Date.now() >= commandIndexRetryAt) {
    // One-time migration for commands queued before the direct-pointer index
    // existed. This is never part of the normal per-poll path.
    commandIndexRetryAt = Date.now() + 60 * 60 * 1000;
    const names = await listAllKeys(kv, "command:", 1000);
    const queued = (await Promise.all(names.map(async (name) => ({ name, item: await kv.get(name, "json") }))))
      .filter(({ item }) => item && item.device_sn === serial && ["queued", "sent"].includes(item.status) && item.command)
      .sort((a, b) => Number(a.item.id) - Number(b.item.id));
    for (let i = 0; i < queued.length; i++) {
      const nextId = queued[i + 1]?.item.id;
      if (nextId) await kv.put(queued[i].name, JSON.stringify({ ...queued[i].item, next_command_id: nextId }));
    }
    if (queued.length) {
      headId = String(queued[0].item.id);
      await kv.put("meta:command-head", headId);
      await kv.put("meta:command-tail", String(queued[queued.length - 1].item.id));
    }
    await kv.put("meta:command-index-ready", "1");
  }
  for (let step = 0; headId && step < 100; step++) {
    const name = commandKey(headId);
    const item = await kv.get(name, "json");
    if (!item) return null;
    if (item.device_sn === serial && ["queued", "sent"].includes(item.status) && item.command) return { name, item };
    headId = item.next_command_id ? String(item.next_command_id) : "";
    if (headId) await kv.put("meta:command-head", headId);
    else {
      await kv.put("meta:command-head", "");
      await kv.put("meta:command-tail", "");
    }
  }
  return null;
}

async function recordDeviceCommandResult(kv, serial, id, result, commandName = "") {
  if (!id) return;
  const key = commandKey(id);
  const item = await kv.get(key, "json");
  if (!item || item.device_sn !== serial) return;
  if (item.status === "applied" || item.status === "failed") return;
  const success = String(result) === "0";
  const finished = { ...item, command: undefined, status: success ? "applied" : "failed", device_result: String(result || "unknown"), completed_at: new Date().toISOString(), command_name: commandName };
  await kv.put(key, JSON.stringify(finished)).catch(() => {});
  relayBuffer.set(`cmdresult:${id}`, finished);
  if (item.device_pin) {
    const userId = userKey(item.device_pin);
    const user = await kv.get(userId, "json");
    const syncStatus = success ? "on device" : `sync failed (${result || "unknown"})`;
    if (user && user.sync_status !== syncStatus) await kv.put(userId, JSON.stringify({ ...user, sync_status: syncStatus, updated_at: new Date().toISOString() }));
  }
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
    * { box-sizing: border-box; }
    body { margin: 0; background: #f4f6fa; color: #172033; }
    main { max-width: 1180px; margin: 32px auto; padding: 0 18px; }
    header { display:flex; align-items:center; justify-content:space-between; gap:16px; margin-bottom:22px; }
    h1 { margin:0; font-size:27px; }
    h2 { margin:0; font-size:20px; }
    .sub,.muted { color:#667085; font-size:14px; }
    .sub { margin-top:6px; }
    .bar,.tabs,.filters,.actions { display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
    button { border:0; border-radius:8px; background:#1d4ed8; color:white; padding:10px 14px; font-weight:650; cursor:pointer; }
    button.secondary { color:#344054; background:#eef2f7; }
    button:disabled { opacity:.5; cursor:default; }
    .tabs { border-bottom:1px solid #dce2ea; margin-bottom:18px; }
    .tabs button { background:transparent; color:#475467; border-radius:8px 8px 0 0; }
    .tabs button.active { color:#1746a2; background:#e9efff; }
    .cards { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:14px; margin:18px 0; }
    .card,.panel,.tablewrap { background:white; border:1px solid #e5e9f0; border-radius:12px; box-shadow:0 2px 10px #1720330b; }
    .card { padding:16px 19px; }
    .label { color:#667085; font-size:13px; }
    .value { font-size:27px; font-weight:700; margin-top:5px; }
    .panel { padding:18px; margin:16px 0; }
    .panelhead { display:flex; justify-content:space-between; align-items:center; gap:12px; margin-bottom:14px; }
    .tablewrap { overflow:auto; }
    table { border-collapse:collapse; width:100%; min-width:740px; }
    th,td { text-align:left; padding:12px 14px; border-bottom:1px solid #edf0f5; vertical-align:middle; }
    th { color:#667085; font-size:12px; text-transform:uppercase; letter-spacing:.04em; background:#fafbfc; }
    tr:last-child td { border-bottom:0; }
    .pill { display:inline-block; border-radius:999px; padding:4px 9px; font-size:12px; font-weight:700; }
    .entry { color:#067647; background:#ecfdf3; }
    .exit { color:#175cd3; background:#eff8ff; }
    .other { color:#6941c6; background:#f4f3ff; }
    .empty { padding:28px; text-align:center; color:#667085; }
    .notice { border:1px solid #fedf89; background:#fffaeb; color:#7a2e0e; padding:12px 14px; border-radius:9px; line-height:1.5; margin:14px 0; }
    .ok { color:#067647; }
    .error { color:#b42318; }
    .formgrid { display:grid; grid-template-columns:1fr 1fr; gap:12px; }
    label { display:block; color:#475467; font-size:13px; font-weight:600; }
    input[type=text],input[type=search] { display:block; width:100%; margin-top:6px; padding:10px 11px; border:1px solid #cfd6e1; border-radius:8px; font:inherit; }
    .methods { display:flex; gap:14px; flex-wrap:wrap; margin-top:8px; }
    .methods label { display:flex; align-items:center; gap:6px; font-weight:500; }
    .hide { display:none !important; }
    footer { color:#667085; font-size:12px; margin-top:18px; line-height:1.5; }
    @media(max-width:650px) { main{margin:20px auto}.cards{grid-template-columns:1fr 1fr}.formgrid{grid-template-columns:1fr}header{align-items:flex-start;flex-direction:column}.panelhead{align-items:flex-start;flex-direction:column} }
  </style>
</head>
<body>
  <main>
    <header>
      <div><h1>eSSL Attendance</h1><div class="sub">Test directory and complete punch list from this Worker</div></div>
      <div class="bar"><button class="secondary" id="refresh">Refresh</button></div>
    </header>
    <div class="notice"><strong>Device records are being preserved.</strong> The Worker saves punches in temporary memory and acknowledges uploads with <code>OK</code> so the terminal sends all batches and real-time punches; it never issues a delete or clear-log command. Duplicate punches are stored once.</div>
    <nav class="tabs"><button class="active" data-tab="attendance">Attendance</button><button data-tab="users">Users</button></nav>
    <section id="attendancePage">
      <div class="cards">
        <div class="card"><div class="label">Loaded punches</div><div class="value" id="punchCount">0</div></div>
        <div class="card"><div class="label">Entries</div><div class="value" id="entryCount">0</div></div>
        <div class="card"><div class="label">Exits</div><div class="value" id="exitCount">0</div></div>
      </div>
      <section class="panel">
        <div class="panelhead"><div><h2>Attendance records</h2><div class="muted" id="attendanceNote">Loading records…</div></div>
          <div class="filters"><button type="button" class="secondary" id="syncAttendance">Sync all attendance from device</button><input type="search" id="attendanceSearch" placeholder="Filter loaded records by PIN or name"></div>
        </div>
        <div class="tablewrap"><table><thead><tr><th>Date and time</th><th>Employee</th><th>PIN</th><th>Event</th><th>Verified by</th></tr></thead><tbody id="punchRows"></tbody></table><div id="punchEmpty" class="empty hide">No punches stored yet.</div></div>
        <div class="actions" style="margin-top:14px"><button id="loadMore" class="secondary">Load older punches</button><span id="attendanceMessage" class="muted"></span></div>
      </section>
    </section>
    <section id="usersPage" class="hide">
      <section class="panel">
        <div class="panelhead"><div><h2 id="formTitle">Add a user</h2><div class="muted">Save a user here and queue an add/update command for the terminal.</div></div></div>
        <form id="userForm">
          <div class="formgrid">
            <label>Employee ID<input type="text" id="employeeId" maxlength="64" required autocomplete="off"></label>
            <label>Machine user number (ADMS PIN)<input type="text" id="userPin" maxlength="32" required autocomplete="off"><span class="muted">This is the number attached to punches; the entry passcode is a separate field.</span></label>
            <label>Employee name<input type="text" id="userName" maxlength="120" required autocomplete="off"></label>
            <label>Entry passcode (optional)<input type="password" id="userPasscode" maxlength="16" inputmode="numeric" autocomplete="new-password"><span class="muted">Leave blank when editing to keep the current passcode.</span></label>
            <label>Card number (optional)<input type="text" id="cardNumber" maxlength="32" autocomplete="off"><span class="muted">Leave blank when editing to keep the current card.</span></label>
          </div>
          <div style="margin-top:14px"><label>Methods for this user</label><div class="methods">
            <label><input type="checkbox" name="method" value="PIN / password"> PIN / password</label>
            <label><input type="checkbox" name="method" value="Fingerprint"> Fingerprint</label>
            <label><input type="checkbox" name="method" value="Card"> Card</label>
            <label><input type="checkbox" name="method" value="Face"> Face</label>
            <label><input type="checkbox" name="method" value="Other"> Other</label>
          </div></div>
          <div class="actions" style="margin-top:16px"><button type="submit" id="saveUser">Save and send to machine</button><button type="button" class="secondary hide" id="cancelEdit">Cancel edit</button><span id="userMessage" class="muted"></span></div>
        </form>
      </section>
      <section class="panel">
        <div class="panelhead"><div><h2>Users</h2><div class="muted" id="userCount">Loading users…</div></div><div class="filters"><input type="search" id="userSearch" placeholder="Search by employee ID, machine PIN, or name" style="max-width:330px"><button class="secondary" id="syncUsers">Read users from machine</button></div></div>
        <div class="tablewrap"><table><thead><tr><th>Employee ID</th><th>Machine user number</th><th>Name</th><th>Methods</th><th>Machine status</th><th>Action</th></tr></thead><tbody id="userRows"></tbody></table><div id="userEmpty" class="empty hide">No users yet. Add one or read users from the machine.</div></div>
      </section>
      <div class="notice">Entry passcodes and card numbers are sent in the ADMS user update command. Your terminal currently connects over HTTP, so those command values travel unencrypted. The terminal must be reachable and polling the Worker to receive a command. Fingerprint templates must be enrolled on the terminal; this page does not create or delete biometric templates.</div>
    </section>
    <footer>Attendance records and user directory entries are stored in the configured ATTENDANCE KV namespace. The Worker contains no device log deletion command. Keep a separate backup for long-term records.</footer>
  </main>
  <script>
    const allPunches = [];
    let users = [];
    let punchCursor = null;
    let punchComplete = false;
    let editingPin = null;
    let refreshingPunches = false;
    const byId = id => document.getElementById(id);
    const safeDate = value => { const date = new Date(value); return Number.isNaN(date.getTime()) ? value : new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'medium'}).format(date); };
    const cell = value => { const td = document.createElement('td'); td.textContent = value ?? ''; return td; };
    async function api(path, options) {
      const response = await fetch(path, { cache:'no-store', credentials:'same-origin', ...options });
      const body = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(body.error || ('Request failed (' + response.status + ')'));
      return body;
    }
    function showMessage(id, message, error = false) {
      const node = byId(id); node.textContent = message; node.className = error ? 'error' : 'ok';
    }
    function renderPunches() {
      const query = byId('attendanceSearch').value.trim().toLowerCase();
      const nameMap = new Map(users.map(user => [user.device_pin, user.name]));
      const shown = allPunches.filter(p => {
        const userName = nameMap.get(p.emp_code) || p.user_name || '';
        return !query || [p.emp_code,userName,p.method,p.status].some(value => String(value || '').toLowerCase().includes(query));
      });
      const body = byId('punchRows'); body.replaceChildren();
      for (const punch of shown) {
        const tr = document.createElement('tr');
        tr.append(cell(safeDate(punch.punched_at)), cell(nameMap.get(punch.emp_code) || punch.user_name || 'Name not added'), cell(punch.emp_code));
        const status = document.createElement('td'); const badge = document.createElement('span');
        const statusLabel = punch.status || (punch.state === 0 ? 'Entry' : punch.state === 1 ? 'Exit' : 'Other');
        const methodLabel = punch.method || (punch.verify === undefined ? 'Unknown' : 'Verification code ' + punch.verify);
        badge.className = 'pill ' + (punch.state === 0 ? 'entry' : punch.state === 1 ? 'exit' : 'other'); badge.textContent = statusLabel;
        status.append(badge); tr.append(status, cell(methodLabel)); body.append(tr);
      }
      byId('punchEmpty').classList.toggle('hide', shown.length !== 0);
      byId('punchCount').textContent = allPunches.length;
      byId('entryCount').textContent = allPunches.filter(p => p.state === 0).length;
      byId('exitCount').textContent = allPunches.filter(p => p.state === 1).length;
      byId('attendanceNote').textContent = allPunches.length + ' loaded; new punches refresh automatically about every 5 minutes.';
      byId('loadMore').disabled = punchComplete;
      if (punchComplete) byId('loadMore').textContent = 'All punches loaded';
    }
    async function loadPunches(reset = false) {
      const button = byId('loadMore'); button.disabled = true;
      if (reset) { allPunches.length = 0; punchCursor = null; punchComplete = false; button.textContent = 'Load older punches'; }
      try {
        const query = new URLSearchParams({ limit:'100' }); if (punchCursor) query.set('cursor', punchCursor);
        const data = await api('/api/attendance?' + query.toString());
        const known = new Set(allPunches.map(p => p.record_id || [p.emp_code, p.punched_at, p.state, p.verify].join('|')));
        for (const punch of data.records) {
          const id = punch.record_id || [punch.emp_code, punch.punched_at, punch.state, punch.verify].join('|');
          if (!known.has(id)) { allPunches.push(punch); known.add(id); }
        }
        punchCursor = data.cursor || null; punchComplete = data.complete;
        renderPunches(); showMessage('attendanceMessage', data.records.length ? 'Loaded ' + data.records.length + ' more.' : 'No more records.');
      } catch (error) { showMessage('attendanceMessage', error.message, true); button.disabled = false; }
    }
    async function refreshLatestPunches() {
      if (refreshingPunches) return;
      refreshingPunches = true;
      try {
        const data = await api('/api/attendance?limit=25');
        const all = new Map(allPunches.map(p => [p.record_id || [p.emp_code, p.punched_at, p.state, p.verify].join('|'), p]));
        for (const punch of data.records) all.set(punch.record_id || [punch.emp_code, punch.punched_at, punch.state, punch.verify].join('|'), punch);
        allPunches.splice(0, allPunches.length, ...[...all.values()].sort((a,b) => b.punched_at.localeCompare(a.punched_at)));
        renderPunches();
        showMessage('attendanceMessage', 'Updated ' + new Date().toLocaleTimeString() + '.');
      } catch (error) {
        showMessage('attendanceMessage', error.message, true);
      } finally { refreshingPunches = false; }
    }
    function renderUsers() {
      const query = byId('userSearch').value.trim().toLowerCase();
      const shown = users.filter(u => !query || [u.employee_id,u.device_pin,u.name].some(value => String(value || '').toLowerCase().includes(query)));
      const body = byId('userRows'); body.replaceChildren();
      for (const user of shown) {
        const tr = document.createElement('tr');
        tr.append(cell(user.employee_id), cell(user.device_pin), cell(user.name), cell(user.methods.join(', ') || (user.card_present ? 'Card on device' : 'Not specified')), cell(user.sync_status));
        const action = document.createElement('td'); const button = document.createElement('button'); button.className = 'secondary'; button.textContent = 'Edit';
        button.addEventListener('click', () => beginEdit(user)); action.append(button); tr.append(action); body.append(tr);
      }
      byId('userEmpty').classList.toggle('hide', shown.length !== 0);
      byId('userCount').textContent = users.length + ' user' + (users.length === 1 ? '' : 's');
    }
    async function loadUsers() {
      try { const data = await api('/api/users'); users = data.users; renderUsers(); renderPunches(); }
      catch (error) { byId('userCount').textContent = error.message; }
    }
    function beginEdit(user) {
      editingPin = user.device_pin; byId('userPin').value = user.device_pin; byId('userPin').disabled = true;
      byId('employeeId').value = user.employee_id; byId('userName').value = user.name;
      byId('userPasscode').value = ''; byId('cardNumber').value = '';
      document.querySelectorAll('input[name="method"]').forEach(input => { input.checked = user.methods.includes(input.value); });
      byId('formTitle').textContent = 'Edit user'; byId('saveUser').textContent = 'Save changes'; byId('cancelEdit').classList.remove('hide');
      document.querySelector('[data-tab="users"]').click(); byId('userName').focus();
    }
    function resetForm() {
      editingPin = null; byId('userForm').reset(); byId('userPin').disabled = false;
      byId('formTitle').textContent = 'Add a user'; byId('saveUser').textContent = 'Save and send to machine'; byId('cancelEdit').classList.add('hide');
    }
    byId('userForm').addEventListener('submit', async event => {
      event.preventDefault();
      const user = {
        employee_id:byId('employeeId').value.trim(), device_pin:byId('userPin').value.trim(),
        name:byId('userName').value.trim(), passcode:byId('userPasscode').value,
        card_number:byId('cardNumber').value.trim(),
        methods:[...document.querySelectorAll('input[name="method"]:checked')].map(input => input.value),
      };
      try {
        const data = await api('/api/users', { method:editingPin ? 'PUT' : 'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(user) });
        users = data.users; renderUsers(); resetForm(); showMessage('userMessage', 'User saved; command ' + data.command_id + ' is ' + data.sync_status + '.');
      } catch (error) { showMessage('userMessage', error.message, true); }
    });
    byId('syncAttendance').addEventListener('click', async () => {
      try {
        const data = await api('/api/device/attendance/sync', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({}) });
        showMessage('attendanceMessage', 'Attendance sync queued (command ' + data.command_id + '). Records will appear as the terminal uploads them.');
      } catch (error) { showMessage('attendanceMessage', error.message, true); }
    });
    byId('syncUsers').addEventListener('click', async () => {
      try {
        const data = await api('/api/device/users/sync', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({}) });
        showMessage('userCount', 'User list request queued (command ' + data.command_id + '). Refresh after the terminal responds.');
      } catch (error) { showMessage('userCount', error.message, true); }
    });
    byId('cancelEdit').addEventListener('click', resetForm);
    byId('refresh').addEventListener('click', async () => { await Promise.all([refreshLatestPunches(), loadUsers()]); });
    byId('loadMore').addEventListener('click', () => loadPunches(false));
    byId('attendanceSearch').addEventListener('input', renderPunches);
    byId('userSearch').addEventListener('input', renderUsers);
    document.querySelectorAll('[data-tab]').forEach(button => button.addEventListener('click', () => {
      document.querySelectorAll('[data-tab]').forEach(item => item.classList.toggle('active', item === button));
      byId('attendancePage').classList.toggle('hide', button.dataset.tab !== 'attendance');
      byId('usersPage').classList.toggle('hide', button.dataset.tab !== 'users');
    }));
    Promise.all([loadPunches(true), loadUsers()]);
    // KV list operations are capped at 1,000/day on Workers Free. Avoid a full
    // namespace scan every 30 seconds; the local relay handles live delivery.
    setInterval(refreshLatestPunches, 5 * 60 * 1000);
  </script>
</body>
</html>`;
}

async function handleUserApi(request, env, method) {
  if (!env.ATTENDANCE) return json({ error: "ATTENDANCE KV binding is missing." }, 503);
  if (method === "GET") return json({ users: await getUsers(env.ATTENDANCE) });
  if (!sameOriginJson(request, new URL(request.url))) return json({ error: "Request must come from this dashboard." }, 403);
  if (method !== "POST" && method !== "PUT") return json({ error: "Method not allowed." }, 405);

  let input;
  try { input = await request.json(); } catch { return json({ error: "Invalid JSON." }, 400); }
  const employeeId = String(input.employee_id || "").trim();
  const devicePin = String(input.device_pin || "").trim();
  const name = String(input.name || "").trim();
  const passcode = String(input.passcode || "").trim();
  const cardNumber = String(input.card_number || "").trim();
  const methods = Array.isArray(input.methods) ? [...new Set(input.methods.filter(value => USER_METHODS.includes(value)))] : [];
  if (!employeeId || employeeId.length > 64 || /[\u0000-\u001f]/.test(employeeId)) return json({ error: "Enter a valid employee ID (1–64 characters)." }, 400);
  if (!devicePin || devicePin.length > 32 || /[=\u0000-\u001f]/.test(devicePin)) return json({ error: "Enter a valid machine user number / ADMS PIN (1–32 characters)." }, 400);
  if (!name || name.length > 120) return json({ error: "Enter a name (1–120 characters)." }, 400);
  if (passcode && (!/^\d{1,16}$/.test(passcode))) return json({ error: "Passcode must contain 1–16 digits." }, 400);
  if (cardNumber && (cardNumber.length > 32 || /[\u0000-\u001f]/.test(cardNumber))) return json({ error: "Card number must be 1–32 characters." }, 400);

  const key = userKey(devicePin);
  const existing = await env.ATTENDANCE.get(key, "json");
  if (method === "POST" && existing) return json({ error: "That machine user number already exists. Use Edit in the Users list." }, 409);
  if (method === "PUT" && !existing) return json({ error: "That user was not found. Refresh the user list." }, 404);
  const duplicateEmployee = (await getUsers(env.ATTENDANCE)).find(user => user.employee_id === employeeId && user.device_pin !== devicePin);
  if (duplicateEmployee) return json({ error: "That employee ID is already assigned to another machine user." }, 409);

  const fields = [`PIN=${commandField(devicePin)}`, `Name=${commandField(name)}`, "Pri=0"];
  if (passcode) fields.push(`Passwd=${commandField(passcode)}`);
  if (cardNumber) fields.push(`Card=${commandField(cardNumber)}`);
  const command = `DATA UPDATE USERINFO ${fields.join("\t")}`;
  const queued = await queueCommand(env, "update-user", command, devicePin);
  const now = new Date().toISOString();
  await env.ATTENDANCE.put(key, JSON.stringify({
    employee_id: employeeId,
    device_pin: devicePin,
    name,
    methods,
    card_present: Boolean(cardNumber) || Boolean(existing?.card_present),
    sync_status: "queued",
    sync_command_id: queued.id,
    created_at: existing?.created_at || now,
    updated_at: now,
  }));
  return json({ users: await getUsers(env.ATTENDANCE), command_id: queued.id, sync_status: "queued" }, method === "POST" ? 201 : 200);
}

async function handleDeviceUsersSync(request, env) {
  if (!env.ATTENDANCE) return json({ error: "ATTENDANCE KV binding is missing." }, 503);
  if (!sameOriginJson(request, new URL(request.url))) return json({ error: "Request must come from this dashboard." }, 403);
  const queued = await queueCommand(env, "query-users", "DATA QUERY USERINFO");
  return json({ command_id: queued.id, sync_status: "queued" }, 202);
}

async function handleDeviceAttendanceSync(request, env) {
  if (!env.ATTENDANCE) return json({ error: "ATTENDANCE KV binding is missing." }, 503);
  if (!sameOriginJson(request, new URL(request.url))) return json({ error: "Request must come from this dashboard." }, 403);
  const queued = await queueCommand(
    env,
    "query-attendance",
    "DATA QUERY ATTLOG StartTime=2000-01-01 00:00:00\tEndTime=2099-12-31 23:59:59",
  );
  return json({ command_id: queued.id, sync_status: "queued" }, 202);
}

async function handleRelayPull(env, request) {
  const punches = [];
  const users = [];
  const command_results = [];
  const events = [];

  for (const [key, data] of relayBuffer.entries()) {
    if (key.startsWith("punch:")) punches.push({ key, data });
    else if (key.startsWith("user:")) users.push({ key, data });
    else if (key.startsWith("cmdresult:")) command_results.push({ key, data });
    else if (key.startsWith("event:")) events.push({ key, data });
  }

  // A full recovery scan is opt-in and infrequent. Normal relay polling uses
  // only the isolate's unacknowledged event buffer and performs no KV list().
  const url = new URL(request.url);
  if (env.ATTENDANCE && url.searchParams.get("history") === "1") {
    const [punchKeys, userKeys] = await Promise.all([
      listAllKeys(env.ATTENDANCE, "punch:", 1000),
      listAllKeys(env.ATTENDANCE, "user:", 1000),
    ]);
    const seenPunches = new Set(punches.map(p => p.key));
    const seenUsers = new Set(users.map(u => u.key));
    const kvPunches = await Promise.all(punchKeys.filter(k => !seenPunches.has(k)).map(async key => ({ key, data: await env.ATTENDANCE.get(key, "json") })));
    const kvUsers = await Promise.all(userKeys.filter(k => !seenUsers.has(k)).map(async key => ({ key, data: await env.ATTENDANCE.get(key, "json") })));
    for (const item of kvPunches) if (item.data) punches.push(item);
    for (const item of kvUsers) if (item.data) users.push(item);
  }

  return json({ punches, users, command_results, events });
}

async function handleRelayAck(request) {
  let input;
  try { input = await request.json(); } catch { return json({ error: "Invalid JSON." }, 400); }
  const keys = Array.isArray(input.keys) ? input.keys : [];
  let deleted = 0;
  for (const key of keys) {
    if (typeof key === "string" && relayBuffer.delete(key)) deleted++;
  }
  return json({ deleted });
}

async function handleRelayCommands(request, env) {
  let input;
  try { input = await request.json(); } catch { return json({ error: "Invalid JSON." }, 400); }
  const list = Array.isArray(input.commands) ? input.commands : [];
  let accepted = 0;
  for (const cmd of list) {
    const id = Number.parseInt(cmd.id, 10);
    if (!id || !cmd.command) continue;
    const item = {
      id,
      device_sn: cmd.device_sn || env.DEVICE_SN,
      action: cmd.action || "relay",
      device_pin: cmd.device_pin || "",
      command: cmd.command,
      status: "queued",
      created_at: cmd.created_at || new Date().toISOString(),
    };
    const key = commandKey(id);
    if (env.ATTENDANCE) {
      const existing = await env.ATTENDANCE.get(key, "json").catch(() => null);
      if (!existing) {
        await env.ATTENDANCE.put(key, JSON.stringify(item)).catch(() => {});
        await enqueueCommandPointer(env.ATTENDANCE, item).catch(() => {});
      }
    }
    if (!relayBuffer.has(key)) {
      relayBuffer.set(key, item);
      accepted++;
    }
  }
  return json({ accepted });
}

async function handleAttendanceApi(url, env) {
  if (!env.ATTENDANCE) return json({ error: "ATTENDANCE KV binding is missing." }, 503);
  const limit = Math.max(1, Math.min(PAGE_SIZE, Number.parseInt(url.searchParams.get("limit") || "100", 10) || PAGE_SIZE));
  const cursor = url.searchParams.get("cursor") || undefined;
  const page = await env.ATTENDANCE.list({ prefix: "punch:", limit, ...(cursor ? { cursor } : {}) });
  const records = (await Promise.all(page.keys.map(async key => {
    const record = await env.ATTENDANCE.get(key.name, "json");
    return record ? { ...record, record_id: key.name } : null;
  }))).filter(Boolean);
  return json({ records, cursor: page.list_complete ? null : page.cursor, complete: page.list_complete });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.toLowerCase().replace(/\.aspx$/, "");
    const serial = url.searchParams.get("SN");

    if (env.BACKEND_URL) {
      if (["/dashboard", "/api/attendance", "/api/users", "/api/device/users/sync", "/api/device/attendance/sync", "/api/device/events"].includes(path)) {
        if (url.protocol !== "https:") { url.protocol = "https:"; return Response.redirect(url.toString(), 301); }
        const auth = basicAuth(request, env);
        if (auth.missing) return text("Dashboard password is not configured", 503);
        if (!auth.ok) return unauthorized();
      }
      const target = new URL(url.pathname + url.search, env.BACKEND_URL);
      return fetch(new Request(target.toString(), request));
    }

    if (["/dashboard", "/api/attendance", "/api/users", "/api/device/users/sync", "/api/device/attendance/sync", "/api/relay/pull", "/api/relay/ack", "/api/relay/commands"].includes(path)) {
      if (url.protocol !== "https:") { url.protocol = "https:"; return Response.redirect(url.toString(), 301); }
      const auth = basicAuth(request, env);
      if (auth.missing) return text("Dashboard password is not configured", 503);
      if (!auth.ok) return unauthorized();
      try {
        if (path === "/dashboard" && request.method === "GET") {
          return new Response(dashboardHtml(), { headers:{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"} });
        }
        if (path === "/api/attendance" && request.method === "GET") return await handleAttendanceApi(url, env);
        if (path === "/api/users") return await handleUserApi(request, env, request.method);
        if (path === "/api/device/users/sync" && request.method === "POST") return await handleDeviceUsersSync(request, env);
        if (path === "/api/device/attendance/sync" && request.method === "POST") return await handleDeviceAttendanceSync(request, env);
        if (path === "/api/relay/pull" && request.method === "GET") return await handleRelayPull(env, request);
        if (path === "/api/relay/ack" && request.method === "POST") return await handleRelayAck(request);
        if (path === "/api/relay/commands" && request.method === "POST") return await handleRelayCommands(request, env);
        return json({ error: "Method not allowed." }, 405);
      } catch (error) {
        console.error("API error on " + path + ":", error);
        return json({ error: error?.message || "Internal server error." }, 500);
      }
    }

    if (path === "/") return text("ADMS receiver online. Open /dashboard to view attendance and the test user directory.");
    if (path === "/health") return json({ status: "ONLINE", service: "eSSL ADMS receiver" });
    if (!path.startsWith("/iclock/")) return text("Not Found", 404);
    if (!env.DEVICE_SN || serial !== env.DEVICE_SN) return text("Forbidden", 403);

    if (path === "/iclock/cdata" && request.method === "GET") {
      return text(
        "GET OPTION FROM: " + serial +
        "\nStamp=0\nOpStamp=0\nErrorDelay=30\nDelay=5\nTransInterval=1" +
        "\nTransFlag=1111000000\nRealtime=1\nEncrypt=0\n"
      );
    }

    if (path === "/iclock/cdata" && request.method === "POST") {
      const table = url.searchParams.get("table");

      if (table === "USERINFO" || table === "OPERLOG") {
        const parsedUsers = parseUserInfo(await request.text());
        for (const u of parsedUsers) {
          relayBuffer.set(userKey(u.device_pin), {
            employee_id: "",
            device_pin: u.device_pin,
            name: u.name,
            methods: u.methods || [],
            card_present: Boolean(u.card_present),
            sync_status: "on device",
          });
        }
        relayBuffer.set(`event:${Date.now()}:${crypto.randomUUID()}`, {
          device_sn: serial, endpoint: "/iclock/cdata", table_name: table, row_count: parsedUsers.length,
          note: parsedUsers.length ? "Imported users" : "Device log acknowledged", created_at: new Date().toISOString(),
        });
        if (env.ATTENDANCE) {
          await importDeviceUsers(env.ATTENDANCE, parsedUsers).catch(() => {});
        }
        return text("OK");
      }

      // Do not read unknown tables; they can contain biometric templates or other records.
      if (table !== "ATTLOG") return text("OK");

      const punches = parsePunches(await request.text());
      if (!punches.length) console.log("ATTLOG upload received but no valid attendance rows were parsed");
      try {
        for (let i = 0; i < punches.length; i += CHUNK) {
          for (const punch of punches.slice(i, i + CHUNK)) {
            const key = await punchKey(serial, punch);
            const record = { device_sn: serial, ...punch };
            relayBuffer.set(key, record);
            if (env.ATTENDANCE && !recentPunchKeys.has(key)) {
              if (!await env.ATTENDANCE.get(key)) await env.ATTENDANCE.put(key, JSON.stringify(record)).catch(() => {});
              recentPunchKeys.add(key);
            }
          }
        }
        if (recentPunchKeys.size > 10000) recentPunchKeys.clear();
        relayBuffer.set(`event:${Date.now()}:${crypto.randomUUID()}`, {
          device_sn: serial, endpoint: "/iclock/cdata", table_name: "ATTLOG", row_count: punches.length,
          note: `Received ${punches.length} punches`, created_at: new Date().toISOString(),
        });
      } catch (error) {
        console.log("attendance storage warning:", String(error));
      }

      if (punches.length) console.log("attendance punches saved:", punches.length);
      return text("OK");
    }

    if (path === "/iclock/getrequest" && request.method === "GET") {
      for (const [key, item] of relayBuffer.entries()) {
        if (key.startsWith("command:") && item && item.device_sn === serial && ["queued", "sent"].includes(item.status) && item.command) {
          if (item.status === "queued") relayBuffer.set(key, { ...item, status: "sent", sent_at: new Date().toISOString() });
          return text(`C:${item.id}:${item.command}\n`);
        }
      }
      if (!env.ATTENDANCE) return text("OK");
      let pending;
      try {
        pending = await pendingDeviceCommand(env.ATTENDANCE, serial);
      } catch (error) {
        console.log("command lookup failed:", String(error));
        return text("OK");
      }
      if (!pending) return text("OK");
      if (pending.item.status === "queued") {
        await env.ATTENDANCE.put(pending.name, JSON.stringify({ ...pending.item, status: "sent", sent_at: new Date().toISOString() })).catch(() => {});
      }
      return text(`C:${pending.item.id}:${pending.item.command}\n`);
    }

    if (path === "/iclock/devicecmd") {
      let fields = url.searchParams;
      if (request.method === "POST") {
        const form = new URLSearchParams(await request.text());
        fields = form;
      }
      const cmdId = fields.get("ID") || fields.get("CmdID");
      const cmdResult = fields.get("Return");
      const cmdName = fields.get("CMD") || "";
      if (cmdId) {
        const relayKey = commandKey(cmdId);
        const relayItem = relayBuffer.get(relayKey);
        if (relayItem && relayItem.device_sn === serial) {
          const success = String(cmdResult) === "0";
          const finished = { ...relayItem, command: undefined, status: success ? "applied" : "failed", device_result: String(cmdResult || "unknown"), completed_at: new Date().toISOString(), command_name: cmdName };
          relayBuffer.delete(relayKey);
          relayBuffer.set(`cmdresult:${cmdId}`, finished);
        }
      }
      if (env.ATTENDANCE) {
        await recordDeviceCommandResult(env.ATTENDANCE, serial, cmdId, cmdResult, cmdName).catch(() => {});
      }
      return text("OK");
    }

    // No device log clear/delete command is ever queued.
    return text("OK");
  },
};
