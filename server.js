const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const app = express();
const server = http.createServer(app);
const io = new Server(server);
app.use(express.static(__dirname + "/public"));

let waiting = null;
const partner = new Map();
const reports = new Map();
const banned = new Set();
const ipOf = s => (s.handshake.headers["x-forwarded-for"] || s.handshake.address || "").split(",")[0].trim();
const sock = id => io.sockets.sockets.get(id);

function unpair(s) {
  const p = partner.get(s.id);
  partner.delete(s.id);
  if (p) {
    partner.delete(p);
    const o = sock(p);
    if (o) o.emit("left");
  }
}

io.on("connection", s => {
  if (banned.has(ipOf(s))) { s.emit("banned"); return s.disconnect(true); }
  io.emit("online", io.engine.clientsCount);
  let last = 0;

  s.on("find", () => {
    unpair(s);
    if (waiting === s.id) waiting = null;
    const o = waiting && sock(waiting);
    if (o) {
      waiting = null;
      partner.set(s.id, o.id);
      partner.set(o.id, s.id);
      s.emit("matched");
      o.emit("matched");
    } else {
      waiting = s.id;
    }
  });

  s.on("msg", t => {
    const p = partner.get(s.id);
    if (!p || typeof t !== "string") return;
    const now = Date.now();
    if (now - last < 300) return;
    last = now;
    io.to(p).emit("msg", t.slice(0, 500));
  });

  s.on("end", () => {
    if (waiting === s.id) waiting = null;
    unpair(s);
  });

  s.on("report", () => {
    const p = partner.get(s.id);
    const o = p && sock(p);
    if (o) {
      const k = ipOf(o);
      const c = (reports.get(k) || 0) + 1;
      reports.set(k, c);
      if (c >= 3) { banned.add(k); o.emit("banned"); o.disconnect(true); }
    }
    unpair(s);
  });

  s.on("disconnect", () => {
    if (waiting === s.id) waiting = null;
    unpair(s);
    io.emit("online", io.engine.clientsCount);
  });
});

server.listen(process.env.PORT || 3000, () => console.log("DU Strangers running"));
