import http from "node:http";
import crypto from "node:crypto";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

const PORT = Number.parseInt(process.env.PORT || "3000", 10) || 3000;
const DEVICE_SN = process.env.DEVICE_SN || "NFZ8263601008";
const DB_PATH = process.env.DB_PATH || path.join(process.cwd(), "essl.db");
const WORKER_URL = (process.env.WORKER_URL ?? "https://essl.shanif-p-raihsoft.workers.dev").replace(/\/+$/, "");
const WORKER_USER = process.env.WORKER_USER || "viewer";
const WORKER_PASSWORD = process.env.WORKER_PASSWORD || "1234";
const IST = "+05:30";
const PAGE_SIZE = 100;

let workerSyncState = { enabled: Boolean(WORKER_URL), last_sync: null, status: WORKER_URL ? "starting" : "disabled", last_error: "" };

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

const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS users (
    device_pin TEXT PRIMARY KEY,
    employee_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    passcode_set INTEGER NOT NULL DEFAULT 0,
    card_present INTEGER NOT NULL DEFAULT 0,
    methods_json TEXT NOT NULL DEFAULT '[]',
    sync_status TEXT NOT NULL DEFAULT 'on device',
    sync_command_id INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE UNIQUE INDEX IF NOT EXISTS idx_users_employee_id
    ON users(employee_id) WHERE employee_id != '';

  CREATE TABLE IF NOT EXISTS punches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_sn TEXT NOT NULL,
    emp_code TEXT NOT NULL,
    punched_at TEXT NOT NULL,
    state INTEGER,
    state_key INTEGER NOT NULL,
    status TEXT NOT NULL,
    verify INTEGER,
    verify_key INTEGER NOT NULL,
    method TEXT NOT NULL,
    work_code TEXT NOT NULL DEFAULT '',
    received_at TEXT NOT NULL,
    UNIQUE(device_sn, emp_code, punched_at, state_key, verify_key)
  );
  CREATE INDEX IF NOT EXISTS idx_punches_time ON punches(punched_at DESC, id DESC);

  CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_sn TEXT NOT NULL,
    action TEXT NOT NULL,
    device_pin TEXT NOT NULL DEFAULT '',
    command TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    device_result TEXT,
    command_name TEXT,
    created_at TEXT NOT NULL,
    sent_at TEXT,
    completed_at TEXT
  );

  CREATE TABLE IF NOT EXISTS device_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_sn TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    table_name TEXT NOT NULL DEFAULT '',
    row_count INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
  );
`);

const stmts = {
  insertPunch: db.prepare(`
    INSERT OR IGNORE INTO punches
      (device_sn, emp_code, punched_at, state, state_key, status, verify, verify_key, method, work_code, received_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `),
  countPunches: db.prepare(`
    SELECT
      COUNT(*) AS total,
      SUM(CASE WHEN state = 0 THEN 1 ELSE 0 END) AS entries,
      SUM(CASE WHEN state = 1 THEN 1 ELSE 0 END) AS exits
    FROM punches
  `),
  getUser: db.prepare(`SELECT * FROM users WHERE device_pin = ?`),
  getUserByEmpId: db.prepare(`SELECT * FROM users WHERE employee_id = ? AND device_pin != ?`),
  listUsers: db.prepare(`
    SELECT * FROM users
    ORDER BY CASE WHEN device_pin GLOB '[0-9]*' THEN CAST(device_pin AS INTEGER) ELSE 999999999 END, device_pin
  `),
  upsertUserFromApp: db.prepare(`
    INSERT INTO users (device_pin, employee_id, name, passcode_set, card_present, methods_json, sync_status, sync_command_id, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?)
    ON CONFLICT(device_pin) DO UPDATE SET
      employee_id = excluded.employee_id,
      name = excluded.name,
      passcode_set = CASE WHEN excluded.passcode_set = 1 THEN 1 ELSE users.passcode_set END,
      card_present = CASE WHEN excluded.card_present = 1 THEN 1 ELSE users.card_present END,
      methods_json = excluded.methods_json,
      sync_status = 'queued',
      sync_command_id = excluded.sync_command_id,
      updated_at = excluded.updated_at
  `),
  upsertUserFromDevice: db.prepare(`
    INSERT INTO users (device_pin, employee_id, name, passcode_set, card_present, methods_json, sync_status, created_at, updated_at)
    VALUES (?, '', ?, 0, ?, '[]', 'on device', ?, ?)
    ON CONFLICT(device_pin) DO UPDATE SET
      name = CASE WHEN excluded.name != '' THEN excluded.name ELSE users.name END,
      card_present = CASE WHEN excluded.card_present = 1 THEN 1 ELSE users.card_present END,
      updated_at = excluded.updated_at
  `),
  insertCommand: db.prepare(`
    INSERT INTO commands (device_sn, action, device_pin, command, status, created_at)
    VALUES (?, ?, ?, ?, 'queued', ?)
  `),
  nextCommand: db.prepare(`
    SELECT * FROM commands
    WHERE device_sn = ? AND status IN ('queued', 'sent')
    ORDER BY id ASC
    LIMIT 1
  `),
  markCommandSent: db.prepare(`UPDATE commands SET status = 'sent', sent_at = ? WHERE id = ? AND status = 'queued'`),
  getCommand: db.prepare(`SELECT * FROM commands WHERE id = ? AND device_sn = ?`),
  finishCommand: db.prepare(`
    UPDATE commands
    SET status = ?, device_result = ?, command_name = ?, completed_at = ?
    WHERE id = ?
  `),
  updateUserSyncStatus: db.prepare(`UPDATE users SET sync_status = ?, updated_at = ? WHERE device_pin = ?`),
  insertEvent: db.prepare(`
    INSERT INTO device_events (device_sn, endpoint, table_name, row_count, note, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `),
  recentEvents: db.prepare(`SELECT * FROM device_events ORDER BY id DESC LIMIT 20`),
  recentCommands: db.prepare(`SELECT id, action, device_pin, status, device_result, created_at, sent_at, completed_at FROM commands ORDER BY id DESC LIMIT 15`),
  queuedCommands: db.prepare(`SELECT * FROM commands WHERE status = 'queued' ORDER BY id ASC LIMIT 50`),
};

function sendText(res, body, status = 200) {
  res.writeHead(status, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" });
  res.end(body);
}

function sendJson(res, value, status = 200) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(JSON.stringify(value));
}

function readBody(req, limitBytes = 5 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > limitBytes) {
        reject(new Error("Payload too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function statusName(state) {
  return Object.hasOwn(STATUS_NAMES, state) ? STATUS_NAMES[state] : `Other (${state ?? "unknown"})`;
}

function verifyName(verify) {
  return Object.hasOwn(VERIFY_NAMES, verify) ? VERIFY_NAMES[verify] : `Other (${verify ?? "unknown"})`;
}

function commandField(value) {
  return String(value ?? "").replace(/[\t\r\n\u0000-\u001f]/g, " ").trim();
}

function parsePunches(raw) {
  const punches = [];
  const now = new Date().toISOString();
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const [pin, rawTime, rawState, rawVerify, rawWorkCode] = trimmed.split("\t");
    if (!pin || !rawTime) continue;
    const punchedAt = rawTime.includes("T") ? rawTime : `${rawTime.replace(" ", "T")}${IST}`;
    if (!Number.isFinite(Date.parse(punchedAt))) continue;
    const stateNum = rawState === undefined || rawState === "" ? null : Number(rawState);
    const verifyNum = rawVerify === undefined || rawVerify === "" ? null : Number(rawVerify);
    const state = Number.isFinite(stateNum) ? stateNum : null;
    const verify = Number.isFinite(verifyNum) ? verifyNum : null;
    punches.push({
      emp_code: pin,
      punched_at: punchedAt,
      state,
      state_key: state ?? -1,
      status: statusName(state),
      verify,
      verify_key: verify ?? -1,
      method: verifyName(verify),
      work_code: rawWorkCode || "",
      received_at: now,
    });
  }
  return punches;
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
    users.push({
      device_pin: devicePin,
      name: nameMatch?.[1]?.trim() || fields.NAME || "",
      card_present: Boolean(cardValue),
    });
  }
  return users;
}

function formatUsers() {
  return stmts.listUsers.all().map((row) => ({
    employee_id: row.employee_id || "",
    device_pin: row.device_pin,
    name: row.name || "",
    methods: JSON.parse(row.methods_json || "[]"),
    passcode_set: Boolean(row.passcode_set),
    card_present: Boolean(row.card_present),
    sync_status: row.sync_status || "on device",
    sync_command_id: row.sync_command_id || null,
    created_at: row.created_at,
    updated_at: row.updated_at,
  }));
}

function queueCommand(serial, action, command, devicePin = "") {
  const now = new Date().toISOString();
  const info = stmts.insertCommand.run(serial, action, devicePin, command, now);
  return { id: Number(info.lastInsertRowid), status: "queued", created_at: now };
}

function logEvent(serial, endpoint, tableName = "", rowCount = 0, note = "") {
  stmts.insertEvent.run(serial, endpoint, tableName, rowCount, note, new Date().toISOString());
}

function dashboardHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>eSSL Local SQLite Attendance</title>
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
    .notice { border:1px solid #b2ddff; background:#eff8ff; color:#1849a9; padding:12px 14px; border-radius:9px; line-height:1.5; margin:14px 0; }
    .ok { color:#067647; }
    .error { color:#b42318; }
    .formgrid { display:grid; grid-template-columns:1fr 1fr; gap:12px; }
    label { display:block; color:#475467; font-size:13px; font-weight:600; }
    input[type=text],input[type=password],input[type=search] { display:block; width:100%; margin-top:6px; padding:10px 11px; border:1px solid #cfd6e1; border-radius:8px; font:inherit; }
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
      <div><h1>eSSL Attendance (Local SQLite)</h1><div class="sub">Saved in local SQLite database (<code>essl.db</code>) with device sync</div></div>
      <div class="bar"><button class="secondary" id="refresh">Refresh</button></div>
    </header>
    <div class="notice"><strong>Local SQLite storage active.</strong> Punches, users, and queued device commands are stored in <code>essl.db</code> on your machine. No clear-log or delete command is ever sent to the terminal.</div>
    <nav class="tabs">
      <button class="active" data-tab="attendance">Attendance</button>
      <button data-tab="users">Users</button>
      <button data-tab="activity">Device Activity</button>
    </nav>
    <section id="attendancePage">
      <div class="cards">
        <div class="card"><div class="label">Total stored punches</div><div class="value" id="punchCount">0</div></div>
        <div class="card"><div class="label">Entries</div><div class="value" id="entryCount">0</div></div>
        <div class="card"><div class="label">Exits</div><div class="value" id="exitCount">0</div></div>
      </div>
      <section class="panel">
        <div class="panelhead"><div><h2>Attendance records</h2><div class="muted" id="attendanceNote">Loading records…</div></div>
          <div class="filters"><button type="button" class="secondary" id="syncAttendance">Get all attendance from device</button><input type="search" id="attendanceSearch" placeholder="Filter by PIN, employee ID, or name"></div>
        </div>
        <div class="tablewrap"><table><thead><tr><th>Date and time</th><th>Employee</th><th>Employee ID</th><th>Machine PIN</th><th>Event</th><th>Verified by</th></tr></thead><tbody id="punchRows"></tbody></table><div id="punchEmpty" class="empty hide">No punches stored yet.</div></div>
        <div class="actions" style="margin-top:14px"><button id="loadMore" class="secondary">Load older punches</button><span id="attendanceMessage" class="muted"></span></div>
      </section>
    </section>
    <section id="usersPage" class="hide">
      <section class="panel">
        <div class="panelhead"><div><h2 id="formTitle">Add a user</h2><div class="muted">Save a user to SQLite and queue an add/update command for the eSSL terminal.</div></div></div>
        <form id="userForm">
          <div class="formgrid">
            <label>Employee ID<input type="text" id="employeeId" maxlength="64" required autocomplete="off"></label>
            <label>Machine user number (ADMS PIN)<input type="text" id="userPin" maxlength="32" required autocomplete="off"><span class="muted">The ID number on the eSSL terminal; entry passcode is separate.</span></label>
            <label>Employee name<input type="text" id="userName" maxlength="120" required autocomplete="off"></label>
            <label>Entry passcode (optional)<input type="password" id="userPasscode" maxlength="16" inputmode="numeric" autocomplete="new-password"><span class="muted">1–16 digits. Leave blank when editing to keep current passcode.</span></label>
            <label>Card number (optional)<input type="text" id="cardNumber" maxlength="32" autocomplete="off"><span class="muted">Leave blank when editing to keep current card.</span></label>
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
        <div class="panelhead"><div><h2>Users</h2><div class="muted" id="userCount">Loading users…</div></div><div class="actions"><button type="button" class="secondary" id="syncUsers">Get users from device</button><input type="search" id="userSearch" placeholder="Search by ID, PIN, or name" style="max-width:300px"></div></div>
        <div class="tablewrap"><table><thead><tr><th>Employee ID</th><th>Machine PIN</th><th>Name</th><th>Methods</th><th>Machine status</th><th>Action</th></tr></thead><tbody id="userRows"></tbody></table><div id="userEmpty" class="empty hide">No users yet. Add a user above or click "Get users from device".</div></div>
      </section>
    </section>
    <section id="activityPage" class="hide">
      <section class="panel">
        <div class="panelhead"><div><h2>Recent device activity & command queue</h2><div class="muted">Shows ATTLOG, USERINFO, OPERLOG uploads and command delivery status.</div></div></div>
        <div class="tablewrap"><table><thead><tr><th>Time</th><th>Endpoint</th><th>Table</th><th>Rows</th><th>Note</th></tr></thead><tbody id="eventRows"></tbody></table></div>
      </section>
      <section class="panel">
        <div class="panelhead"><div><h2>Command queue</h2><div class="muted">Commands sent to the eSSL device on /iclock/getrequest.</div></div></div>
        <div class="tablewrap"><table><thead><tr><th>ID</th><th>Action</th><th>PIN</th><th>Status</th><th>Result</th><th>Created</th></tr></thead><tbody id="commandRows"></tbody></table></div>
      </section>
    </section>
    <footer>Stored locally in SQLite (<code>essl.db</code>). Auto-refreshes every 3 seconds.</footer>
  </main>
  <script>
    const allPunches = [];
    let users = [];
    let offset = 0;
    let totalPunches = 0;
    let editingPin = null;
    let refreshing = false;
    const byId = id => document.getElementById(id);
    const safeDate = value => { const d = new Date(value); return Number.isNaN(d.getTime()) ? value : new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'medium'}).format(d); };
    const cell = value => { const td = document.createElement('td'); td.textContent = value ?? ''; return td; };
    async function api(path, options) {
      const res = await fetch(path, { cache:'no-store', ...options });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error || ('Request failed (' + res.status + ')'));
      return body;
    }
    function showMessage(id, msg, err = false) { const n = byId(id); n.textContent = msg; n.className = err ? 'error' : 'ok'; }
    function renderPunches() {
      const body = byId('punchRows'); body.replaceChildren();
      for (const p of allPunches) {
        const tr = document.createElement('tr');
        tr.append(cell(safeDate(p.punched_at)), cell(p.user_name || 'Name not added'), cell(p.employee_id || '-'), cell(p.emp_code));
        const st = document.createElement('td'); const badge = document.createElement('span');
        badge.className = 'pill ' + (p.state === 0 ? 'entry' : p.state === 1 ? 'exit' : 'other');
        badge.textContent = p.status || 'Other';
        st.append(badge); tr.append(st, cell(p.method || 'Unknown')); body.append(tr);
      }
      byId('punchEmpty').classList.toggle('hide', allPunches.length !== 0);
      byId('attendanceNote').textContent = 'Showing ' + allPunches.length + ' of ' + totalPunches + ' stored punches (auto-refresh 3s).';
      byId('loadMore').disabled = allPunches.length >= totalPunches;
      byId('loadMore').textContent = allPunches.length >= totalPunches ? 'All punches loaded' : 'Load older punches';
    }
    async function loadPunches(reset = false) {
      if (reset) offset = 0;
      const q = byId('attendanceSearch').value.trim();
      const params = new URLSearchParams({ limit: '100', offset: String(offset) });
      if (q) params.set('q', q);
      const data = await api('/api/attendance?' + params.toString());
      if (reset) allPunches.length = 0;
      const seen = new Set(allPunches.map(p => p.id));
      for (const r of data.records) if (!seen.has(r.id)) allPunches.push(r);
      offset = allPunches.length;
      totalPunches = data.total;
      byId('punchCount').textContent = data.stats.total || 0;
      byId('entryCount').textContent = data.stats.entries || 0;
      byId('exitCount').textContent = data.stats.exits || 0;
      renderPunches();
    }
    async function refreshLatest() {
      if (refreshing) return;
      refreshing = true;
      try {
        await Promise.all([loadPunches(true), loadUsers(), loadActivity()]);
      } catch {} finally { refreshing = false; }
    }
    function renderUsers() {
      const q = byId('userSearch').value.trim().toLowerCase();
      const shown = users.filter(u => !q || [u.employee_id, u.device_pin, u.name].some(v => String(v || '').toLowerCase().includes(q)));
      const body = byId('userRows'); body.replaceChildren();
      for (const u of shown) {
        const tr = document.createElement('tr');
        tr.append(cell(u.employee_id || '-'), cell(u.device_pin), cell(u.name), cell((u.methods || []).join(', ') || (u.card_present ? 'Card on device' : 'Not specified')), cell(u.sync_status));
        const td = document.createElement('td'); const btn = document.createElement('button'); btn.className = 'secondary'; btn.textContent = 'Edit';
        btn.addEventListener('click', () => beginEdit(u)); td.append(btn); tr.append(td); body.append(tr);
      }
      byId('userEmpty').classList.toggle('hide', shown.length !== 0);
      byId('userCount').textContent = users.length + ' user' + (users.length === 1 ? '' : 's');
    }
    async function loadUsers() {
      const data = await api('/api/users'); users = data.users; renderUsers();
    }
    async function loadActivity() {
      const data = await api('/api/device/events');
      const eBody = byId('eventRows'); eBody.replaceChildren();
      for (const ev of data.events) {
        const tr = document.createElement('tr');
        tr.append(cell(safeDate(ev.created_at)), cell(ev.endpoint), cell(ev.table_name || '-'), cell(ev.row_count), cell(ev.note || ''));
        eBody.append(tr);
      }
      const cBody = byId('commandRows'); cBody.replaceChildren();
      for (const cmd of data.commands) {
        const tr = document.createElement('tr');
        tr.append(cell(cmd.id), cell(cmd.action), cell(cmd.device_pin || '-'), cell(cmd.status), cell(cmd.device_result ?? '-'), cell(safeDate(cmd.created_at)));
        cBody.append(tr);
      }
    }
    function beginEdit(u) {
      editingPin = u.device_pin; byId('userPin').value = u.device_pin; byId('userPin').disabled = true;
      byId('employeeId').value = u.employee_id || ''; byId('userName').value = u.name || '';
      byId('userPasscode').value = ''; byId('cardNumber').value = '';
      document.querySelectorAll('input[name="method"]').forEach(i => { i.checked = (u.methods || []).includes(i.value); });
      byId('formTitle').textContent = 'Edit user'; byId('saveUser').textContent = 'Save changes'; byId('cancelEdit').classList.remove('hide');
      document.querySelector('[data-tab="users"]').click(); byId('userName').focus();
    }
    function resetForm() {
      editingPin = null; byId('userForm').reset(); byId('userPin').disabled = false;
      byId('formTitle').textContent = 'Add a user'; byId('saveUser').textContent = 'Save and send to machine'; byId('cancelEdit').classList.add('hide');
    }
    byId('userForm').addEventListener('submit', async e => {
      e.preventDefault();
      const payload = {
        employee_id: byId('employeeId').value.trim(),
        device_pin: byId('userPin').value.trim(),
        name: byId('userName').value.trim(),
        passcode: byId('userPasscode').value,
        card_number: byId('cardNumber').value.trim(),
        methods: [...document.querySelectorAll('input[name="method"]:checked')].map(i => i.value),
      };
      try {
        const data = await api('/api/users', { method: editingPin ? 'PUT' : 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(payload) });
        users = data.users; renderUsers(); resetForm();
        showMessage('userMessage', 'User saved to SQLite; command ' + data.command_id + ' queued for device.');
      } catch (err) { showMessage('userMessage', err.message, true); }
    });
    byId('syncUsers').addEventListener('click', async () => {
      try {
        const data = await api('/api/device/users/sync', { method: 'POST', headers: {'Content-Type':'application/json'}, body: '{}' });
        showMessage('userCount', 'User sync queued (command ' + data.command_id + '). Waiting for device poll...');
      } catch (err) { showMessage('userCount', err.message, true); }
    });
    byId('syncAttendance').addEventListener('click', async () => {
      try {
        const data = await api('/api/device/attendance/sync', { method: 'POST', headers: {'Content-Type':'application/json'}, body: '{}' });
        showMessage('attendanceMessage', 'Attendance history sync queued (command ' + data.command_id + ').');
      } catch (err) { showMessage('attendanceMessage', err.message, true); }
    });
    byId('cancelEdit').addEventListener('click', resetForm);
    byId('refresh').addEventListener('click', refreshLatest);
    byId('loadMore').addEventListener('click', () => loadPunches(false));
    byId('attendanceSearch').addEventListener('input', () => loadPunches(true));
    byId('userSearch').addEventListener('input', renderUsers);
    document.querySelectorAll('[data-tab]').forEach(btn => btn.addEventListener('click', () => {
      document.querySelectorAll('[data-tab]').forEach(i => i.classList.toggle('active', i === btn));
      byId('attendancePage').classList.toggle('hide', btn.dataset.tab !== 'attendance');
      byId('usersPage').classList.toggle('hide', btn.dataset.tab !== 'users');
      byId('activityPage').classList.toggle('hide', btn.dataset.tab !== 'activity');
    }));
    refreshLatest();
    setInterval(refreshLatest, 3000);
  </script>
</body>
</html>`;
}

async function handleApi(req, res, url, pathName) {
  if (pathName === "/api/attendance" && req.method === "GET") {
    const limit = Math.max(1, Math.min(PAGE_SIZE, Number.parseInt(url.searchParams.get("limit") || "100", 10) || PAGE_SIZE));
    const offset = Math.max(0, Number.parseInt(url.searchParams.get("offset") || "0", 10) || 0);
    const q = (url.searchParams.get("q") || "").trim().toLowerCase();
    let whereSql = "";
    const params = [];
    if (q) {
      whereSql = `WHERE LOWER(p.emp_code) LIKE ? OR LOWER(COALESCE(u.name, '')) LIKE ? OR LOWER(COALESCE(u.employee_id, '')) LIKE ?`;
      const like = `%${q}%`;
      params.push(like, like, like);
    }
    const records = db.prepare(`
      SELECT p.*, COALESCE(u.name, '') AS user_name, COALESCE(u.employee_id, '') AS employee_id
      FROM punches p
      LEFT JOIN users u ON u.device_pin = p.emp_code
      ${whereSql}
      ORDER BY p.punched_at DESC, p.id DESC
      LIMIT ? OFFSET ?
    `).all(...params, limit, offset);
    const totalRow = db.prepare(`
      SELECT COUNT(*) AS count FROM punches p LEFT JOIN users u ON u.device_pin = p.emp_code ${whereSql}
    `).get(...params);
    const stats = stmts.countPunches.get();
    return sendJson(res, { records, total: totalRow.count, stats });
  }

  if (pathName === "/api/users" && req.method === "GET") {
    return sendJson(res, { users: formatUsers() });
  }

  if (pathName === "/api/users" && (req.method === "POST" || req.method === "PUT")) {
    let input;
    try { input = JSON.parse(await readBody(req)); } catch { return sendJson(res, { error: "Invalid JSON." }, 400); }
    const employeeId = String(input.employee_id || "").trim();
    const devicePin = String(input.device_pin || "").trim();
    const name = String(input.name || "").trim();
    const passcode = String(input.passcode || "").trim();
    const cardNumber = String(input.card_number || "").trim();
    const methods = Array.isArray(input.methods) ? [...new Set(input.methods.filter(v => USER_METHODS.includes(v)))] : [];
    if (!employeeId || employeeId.length > 64 || /[\u0000-\u001f]/.test(employeeId)) return sendJson(res, { error: "Enter a valid employee ID (1–64 characters)." }, 400);
    if (!devicePin || devicePin.length > 32 || /[=\u0000-\u001f]/.test(devicePin)) return sendJson(res, { error: "Enter a valid machine user number / ADMS PIN (1–32 characters)." }, 400);
    if (!name || name.length > 120) return sendJson(res, { error: "Enter a name (1–120 characters)." }, 400);
    if (passcode && !/^\d{1,16}$/.test(passcode)) return sendJson(res, { error: "Passcode must contain 1–16 digits." }, 400);
    if (cardNumber && (cardNumber.length > 32 || /[\u0000-\u001f]/.test(cardNumber))) return sendJson(res, { error: "Card number must be 1–32 characters." }, 400);

    const existing = stmts.getUser.get(devicePin);
    if (req.method === "POST" && existing) return sendJson(res, { error: "That machine user number already exists. Use Edit." }, 409);
    if (req.method === "PUT" && !existing) return sendJson(res, { error: "That user was not found." }, 404);
    if (stmts.getUserByEmpId.get(employeeId, devicePin)) return sendJson(res, { error: "That employee ID is already assigned to another machine user." }, 409);

    const fields = [`PIN=${commandField(devicePin)}`, `Name=${commandField(name)}`, "Pri=0"];
    if (passcode) fields.push(`Passwd=${commandField(passcode)}`);
    if (cardNumber) fields.push(`Card=${commandField(cardNumber)}`);
    const command = `DATA UPDATE USERINFO ${fields.join("\t")}`;
    const queued = queueCommand(DEVICE_SN, "update-user", command, devicePin);
    const now = new Date().toISOString();
    stmts.upsertUserFromApp.run(
      devicePin,
      employeeId,
      name,
      passcode ? 1 : 0,
      cardNumber ? 1 : 0,
      JSON.stringify(methods),
      queued.id,
      now,
      now,
    );
    return sendJson(res, { users: formatUsers(), command_id: queued.id, sync_status: "queued" }, req.method === "POST" ? 201 : 200);
  }

  if (pathName === "/api/device/users/sync" && req.method === "POST") {
    const queued = queueCommand(DEVICE_SN, "query-users", "DATA QUERY USERINFO");
    return sendJson(res, { command_id: queued.id, sync_status: "queued" }, 202);
  }

  if (pathName === "/api/device/attendance/sync" && req.method === "POST") {
    const queued = queueCommand(
      DEVICE_SN,
      "query-attendance",
      "DATA QUERY ATTLOG StartTime=2000-01-01 00:00:00\tEndTime=2099-12-31 23:59:59",
    );
    return sendJson(res, { command_id: queued.id, sync_status: "queued" }, 202);
  }

  if (pathName === "/api/device/events" && req.method === "GET") {
    return sendJson(res, {
      events: stmts.recentEvents.all(),
      commands: stmts.recentCommands.all(),
      worker_sync: workerSyncState,
    });
  }

  return sendJson(res, { error: "Not found" }, 404);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
    const pathName = url.pathname.toLowerCase().replace(/\.aspx$/, "");
    const serial = url.searchParams.get("SN") || "";

    if (pathName === "/" || pathName === "/dashboard") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      res.end(dashboardHtml());
      return;
    }

    if (pathName === "/health") {
      return sendJson(res, { status: "ONLINE", storage: "sqlite", db_path: DB_PATH, worker_sync: workerSyncState });
    }

    if (pathName.startsWith("/api/")) {
      return await handleApi(req, res, url, pathName);
    }

    if (!pathName.startsWith("/iclock/")) {
      return sendText(res, "Not Found", 404);
    }

    if (!serial || serial !== DEVICE_SN) {
      return sendText(res, "Forbidden", 403);
    }

    if (pathName === "/iclock/cdata" && req.method === "GET") {
      logEvent(serial, "/iclock/cdata", "HANDSHAKE", 0, "Device initialized");
      return sendText(
        res,
        "GET OPTION FROM: " + serial +
        "\nStamp=0\nOpStamp=0\nErrorDelay=30\nDelay=5\nTransInterval=1" +
        "\nTransFlag=1111000000\nRealtime=1\nEncrypt=0\n",
      );
    }

    if (pathName === "/iclock/cdata" && req.method === "POST") {
      const table = (url.searchParams.get("table") || "").toUpperCase();
      const body = await readBody(req);

      if (table === "USERINFO" || table === "OPERLOG") {
        const parsedUsers = parseUserInfo(body);
        const now = new Date().toISOString();
        for (const u of parsedUsers) {
          stmts.upsertUserFromDevice.run(u.device_pin, u.name, u.card_present ? 1 : 0, now, now);
        }
        logEvent(serial, "/iclock/cdata", table, parsedUsers.length, parsedUsers.length ? "Imported users" : "Device log acknowledged");
        return sendText(res, "OK");
      }

      if (table === "ATTLOG") {
        const punches = parsePunches(body);
        let inserted = 0;
        for (const p of punches) {
          const r = stmts.insertPunch.run(
            serial, p.emp_code, p.punched_at, p.state, p.state_key,
            p.status, p.verify, p.verify_key, p.method, p.work_code, p.received_at,
          );
          if (r.changes > 0) inserted++;
        }
        logEvent(serial, "/iclock/cdata", "ATTLOG", punches.length, `Inserted ${inserted} new punches`);
        return sendText(res, "OK");
      }

      logEvent(serial, "/iclock/cdata", table || "UNKNOWN", 0, "Ignored table");
      return sendText(res, "OK");
    }

    if (pathName === "/iclock/getrequest" && req.method === "GET") {
      const pending = stmts.nextCommand.get(serial);
      if (!pending) return sendText(res, "OK");
      if (pending.status === "queued") {
        stmts.markCommandSent.run(new Date().toISOString(), pending.id);
      }
      return sendText(res, `C:${pending.id}:${pending.command}\n`);
    }

    if (pathName === "/iclock/devicecmd") {
      let fields = url.searchParams;
      if (req.method === "POST") {
        fields = new URLSearchParams(await readBody(req));
      }
      const cmdId = Number.parseInt(fields.get("ID") || fields.get("CmdID") || "0", 10);
      const result = fields.get("Return");
      const cmdName = fields.get("CMD") || "";
      if (cmdId) {
        const cmd = stmts.getCommand.get(cmdId, serial);
        if (cmd && cmd.status !== "applied" && cmd.status !== "failed") {
          const ok = String(result) === "0";
          const now = new Date().toISOString();
          stmts.finishCommand.run(ok ? "applied" : "failed", String(result ?? "unknown"), cmdName, now, cmdId);
          if (cmd.device_pin) {
            stmts.updateUserSyncStatus.run(ok ? "on device" : `sync failed (${result ?? "unknown"})`, now, cmd.device_pin);
          }
          logEvent(serial, "/iclock/devicecmd", "COMMAND", 1, `Cmd ${cmdId} -> ${ok ? "applied" : "failed (" + result + ")"}`);
        }
      }
      return sendText(res, "OK");
    }

    return sendText(res, "OK");
  } catch (error) {
    console.error("Server error:", error);
    return sendJson(res, { error: error?.message || "Internal server error" }, 500);
  }
});

let syncingWorker = false;
let nextHistorySyncAt = 0;
async function syncWithWorker() {
  if (!WORKER_URL || syncingWorker) return;
  syncingWorker = true;
  const auth = "Basic " + Buffer.from(`${WORKER_USER}:${WORKER_PASSWORD}`).toString("base64");
  const headers = { Authorization: auth, "Content-Type": "application/json" };
  try {
    // Recover persisted records occasionally; normal 3-second syncs only fetch
    // newly buffered events and must not scan KV on every poll.
    const doHistorySync = Date.now() >= nextHistorySyncAt;
    if (doHistorySync) nextHistorySyncAt = Date.now() + 6 * 60 * 60 * 1000;
    const pullUrl = `${WORKER_URL}/api/relay/pull${doHistorySync ? "?history=1" : ""}`;
    const pullRes = await fetch(pullUrl, { headers });
    if (!pullRes.ok) {
      workerSyncState = { enabled: true, last_sync: new Date().toISOString(), status: `error (${pullRes.status})`, last_error: `HTTP ${pullRes.status}` };
      return;
    }
    const pulled = await pullRes.json();
    const ackKeys = [];
    const now = new Date().toISOString();

    for (const item of pulled.users || []) {
      const u = item.data;
      if (!u?.device_pin) continue;
      if (u.employee_id) {
        const existing = stmts.getUser.get(u.device_pin);
        if (!existing) {
          stmts.upsertUserFromDevice.run(u.device_pin, u.name || "", u.card_present ? 1 : 0, now, now);
        }
      } else {
        stmts.upsertUserFromDevice.run(u.device_pin, u.name || "", u.card_present ? 1 : 0, now, now);
      }
    }

    for (const item of pulled.punches || []) {
      const p = item.data;
      if (!p?.emp_code || !p?.punched_at) continue;
      const stateNum = p.state === null || p.state === undefined ? null : Number(p.state);
      const verifyNum = p.verify === null || p.verify === undefined ? null : Number(p.verify);
      const state = Number.isFinite(stateNum) ? stateNum : null;
      const verify = Number.isFinite(verifyNum) ? verifyNum : null;
      stmts.insertPunch.run(
        p.device_sn || DEVICE_SN,
        p.emp_code,
        p.punched_at,
        state,
        state ?? -1,
        p.status || statusName(state),
        verify,
        verify ?? -1,
        p.method || verifyName(verify),
        p.work_code || "",
        p.received_at || now,
      );
      ackKeys.push(item.key);
    }

    for (const item of pulled.command_results || []) {
      const r = item.data;
      if (r?.id) {
        const cmd = stmts.getCommand.get(r.id, r.device_sn || DEVICE_SN);
        if (cmd && cmd.status !== "applied" && cmd.status !== "failed") {
          const ok = r.status === "applied" || String(r.device_result) === "0";
          stmts.finishCommand.run(ok ? "applied" : "failed", String(r.device_result ?? ""), r.command_name || "", r.completed_at || now, r.id);
          if (cmd.device_pin) {
            stmts.updateUserSyncStatus.run(ok ? "on device" : `sync failed (${r.device_result ?? "unknown"})`, now, cmd.device_pin);
          }
        }
      }
      ackKeys.push(item.key);
    }

    for (const item of pulled.events || []) {
      const ev = item.data;
      if (ev?.endpoint) {
        stmts.insertEvent.run(ev.device_sn || DEVICE_SN, ev.endpoint, ev.table_name || "", ev.row_count || 0, ev.note || "", ev.created_at || now);
      }
      ackKeys.push(item.key);
    }

    if (ackKeys.length) {
      await fetch(`${WORKER_URL}/api/relay/ack`, { method: "POST", headers, body: JSON.stringify({ keys: ackKeys }) }).catch(() => {});
    }

    const queued = stmts.queuedCommands.all();
    if (queued.length) {
      const pushRes = await fetch(`${WORKER_URL}/api/relay/commands`, {
        method: "POST",
        headers,
        body: JSON.stringify({ commands: queued }),
      });
      if (pushRes.ok) {
        for (const cmd of queued) stmts.markCommandSent.run(now, cmd.id);
      }
    }

    workerSyncState = { enabled: true, last_sync: now, status: "connected", last_error: "" };
  } catch (error) {
    workerSyncState = { enabled: true, last_sync: new Date().toISOString(), status: "error", last_error: error?.message || String(error) };
  } finally {
    syncingWorker = false;
  }
}

server.listen(PORT, "0.0.0.0", () => {
  console.log(`eSSL local SQLite server running on http://0.0.0.0:${PORT}`);
  console.log(`Dashboard: http://localhost:${PORT}/dashboard`);
  console.log(`SQLite DB: ${DB_PATH}`);
  if (WORKER_URL) {
    console.log(`Syncing with Cloudflare Worker: ${WORKER_URL}`);
    syncWithWorker();
    setInterval(syncWithWorker, 3000);
  }
});
