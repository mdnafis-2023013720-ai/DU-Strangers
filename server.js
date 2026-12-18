const express = require("express");
const http = require("http");
const crypto = require("crypto");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 4e3 });
app.set("trust proxy", 1);
app.use(express.json({ limit: "2kb" }));
app.use(express.static(__dirname + "/public"));

const SECRET = process.env.SECRET || crypto.randomBytes(32).toString("hex");
if (!process.env.SECRET) console.warn("WARNING: set SECRET, or logins and bans reset on every restart.");
const ADMIN_KEY = process.env.ADMIN_KEY || "";
const sha = s => crypto.createHash("sha256").update(SECRET + s).digest("hex").slice(0, 24);
const mac = b => crypto.createHmac("sha256", SECRET).update(b).digest("base64url");
const sign = p => { const b = Buffer.from(JSON.stringify(p)).toString("base64url"); return b + "." + mac(b); };
function verify(t) {
  try {
    const [b, m] = String(t).split(".");
    const ok = mac(b);
    if (!m || m.length !== ok.length || !crypto.timingSafeEqual(Buffer.from(m), Buffer.from(ok))) return null;
    const p = JSON.parse(Buffer.from(b, "base64url").toString());
    return p.exp > Date.now() ? p : null;
  } catch (e) { return null; }
}

/* ---------- DU email access (domain check only, no code) ---------- */
const EMAIL = /^[a-z0-9._-]+@([a-z0-9-]+\.)*du\.ac\.bd$/i;
const hits = new Map();
const banned = new Set();
function limited(k, max, win) {
  const n = Date.now(), a = (hits.get(k) || []).filter(t => n - t < win);
  a.push(n); hits.set(k, a);
  return a.length > max;
}
app.post("/api/login", (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  if (!EMAIL.test(email) || email.length > 80)
    return res.status(400).json({ error: "Please use your DU email (it must end with du.ac.bd)." });
  if (limited("ip" + req.ip, 20, 3600e3))
    return res.status(429).json({ error: "Too many tries. Please wait a few minutes." });
  const id = sha("user" + email);
  if (banned.has(id)) return res.status(403).json({ error: "This account is blocked." });
  res.json({ token: sign({ id, exp: Date.now() + 30 * 864e5 }) });
});

/* ---------- Chat ---------- */
const sockets = () => io.of("/").sockets;
const queue = [];
const pairOf = new Map();
const blocks = new Map();
const strikes = new Map();
const reports = [];
const REASONS = ["spam", "bot", "abuse", "unsafe"];

const otherOf = s => { const p = pairOf.get(s.id); return p && sockets().get(p.a === s.id ? p.b : p.a); };
function unpair(s, tell) {
  const p = pairOf.get(s.id);
  if (!p) return;
  pairOf.delete(p.a); pairOf.delete(p.b);
  const o = sockets().get(p.a === s.id ? p.b : p.a);
  if (o && tell) o.emit("left");
}
const dequeue = s => { const i = queue.indexOf(s.id); if (i > -1) queue.splice(i, 1); };
const blocked = (a, b) => (blocks.get(a) || new Set()).has(b) || (blocks.get(b) || new Set()).has(a);
const online = () => io.emit("online", sockets().size);

io.use((s, next) => {
  const p = verify(s.handshake.auth && s.handshake.auth.token);
  if (!p) return next(new Error("auth"));
  if (banned.has(p.id)) return next(new Error("banned"));
  s.uid = p.id;
  next();
});

io.on("connection", s => {
  for (const o of sockets().values())
    if (o !== s && o.uid === s.uid) { o.emit("dup"); o.disconnect(true); }
  online();
  let last = 0;

  s.on("find", () => {
    unpair(s, true); dequeue(s);
    const i = queue.findIndex(id => {
      const o = sockets().get(id);
      return o && o.uid !== s.uid && !blocked(o.uid, s.uid);
    });
    if (i === -1) { queue.push(s.id); return s.emit("searching"); }
    const o = sockets().get(queue.splice(i, 1)[0]);
    const p = { a: s.id, b: o.id, log: [] };
    pairOf.set(s.id, p); pairOf.set(o.id, p);
    s.emit("matched"); o.emit("matched");
  });

  s.on("msg", t => {
    const p = pairOf.get(s.id), o = otherOf(s);
    if (!p || !o || typeof t !== "string") return;
    const now = Date.now();
    if (now - last < 300) return;
    last = now;
    t = t.slice(0, 500);
    p.log.push({ who: p.a === s.id ? "A" : "B", t, at: now });
    if (p.log.length > 30) p.log.shift();
    o.emit("msg", t);
  });

  s.on("typing", on => { const o = otherOf(s); if (o) o.emit("typing", !!on); });

  s.on("end", () => { dequeue(s); unpair(s, true); });

  s.on("block", () => {
    const o = otherOf(s);
    if (o) {
      if (!blocks.has(s.uid)) blocks.set(s.uid, new Set());
      blocks.get(s.uid).add(o.uid);
    }
    unpair(s, true);
  });

  s.on("report", reason => {
    const p = pairOf.get(s.id), o = otherOf(s);
    if (!p || !o || !REASONS.includes(reason)) return;
    reports.push({ at: new Date().toISOString(), reason, target: o.uid, log: p.log.slice(-20) });
    if (reports.length > 300) reports.shift();
    const c = (strikes.get(o.uid) || 0) + 1;
    strikes.set(o.uid, c);
    if (c >= 3) { banned.add(o.uid); o.emit("banned"); unpair(s, false); return o.disconnect(true); }
    if (!blocks.has(s.uid)) blocks.set(s.uid, new Set());
    blocks.get(s.uid).add(o.uid);
    unpair(s, true);
  });

  s.on("disconnect", () => { dequeue(s); unpair(s, true); online(); });
});

app.get("/admin/reports", (req, res) => {
  if (!ADMIN_KEY || req.query.key !== ADMIN_KEY) return res.sendStatus(404);
  res.json(reports);
});

server.listen(process.env.PORT || 3000, () => console.log("DU Strangers running"));
