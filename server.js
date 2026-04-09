const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const cors = require("cors");
const { spawn, execSync } = require("child_process");
const fs = require("fs");
const path = require("path");
const os = require("os");

const app = express();
app.set("trust proxy", true); // ✅ FIX: รองรับ proxy/hotspot
app.use(cors());
app.use(express.json());

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: "*" } });

// ====================================================================
// ⚙️ CONFIG
// ====================================================================
const TSHARK_PATH = "C:\\Program Files\\Wireshark\\tshark.exe";
const TARGET_IP   = "172.20.10.2"; // ← IP ของ server เครื่องนี้ (แก้ตรงนี้ที่เดียว)
const PORT        = 5000;

// ====================================================================
// 🔍 ตรวจสอบ TShark
// ====================================================================
if (!fs.existsSync(TSHARK_PATH)) {
  console.error("❌ CRITICAL: ไม่พบ tshark.exe ที่", TSHARK_PATH);
  console.error("👉 ติดตั้ง Wireshark หรือแก้ TSHARK_PATH");
  process.exit(1);
}

// ====================================================================
// 🌐 หา Interface ที่มี TARGET_IP อยู่ (อัตโนมัติ)
// ====================================================================
function findInterfaceByIP(targetIP) {
  const nets = os.networkInterfaces();
  for (const [name, addrs] of Object.entries(nets)) {
    for (const addr of addrs) {
      if (addr.family === "IPv4" && addr.address === targetIP) {
        return name;
      }
    }
  }
  return null;
}

function getTsharkInterfaces() {
  try {
    const out = execSync(`"${TSHARK_PATH}" -D`, { encoding: "utf8", timeout: 5000 });
    return out.trim().split(/\r?\n/).map((line) => {
      const m = line.match(/^(\d+)\.\s+(.+)/);
      return m ? { index: m[1], name: m[2] } : null;
    }).filter(Boolean);
  } catch (e) {
    console.error("❌ ดึง interface list จาก tshark ไม่ได้:", e.message);
    return [];
  }
}

function findTsharkInterfaceIndex(osIfaceName) {
  const list = getTsharkInterfaces();
  console.log("📋 TShark Interface List:");
  list.forEach((i) => console.log(`   ${i.index}. ${i.name}`));

  const found = list.find((i) =>
    i.name.toLowerCase().includes(osIfaceName.toLowerCase()) ||
    osIfaceName.toLowerCase().includes(i.name.toLowerCase().split(" ")[0])
  );
  return found ? found.index : null;
}

const osIface = findInterfaceByIP(TARGET_IP);
if (!osIface) {
  console.error(`❌ ไม่พบ Interface ที่มี IP ${TARGET_IP} บนเครื่องนี้`);
  console.error("📋 Interface ที่มี:");
  const nets = os.networkInterfaces();
  for (const [name, addrs] of Object.entries(nets)) {
    addrs.filter(a => a.family === "IPv4").forEach(a => {
      console.error(`   ${name}: ${a.address}`);
    });
  }
  process.exit(1);
}

let MY_IFACE = findTsharkInterfaceIndex(osIface);
if (!MY_IFACE) {
  console.warn(`⚠️ หา tshark index ไม่ได้ — ใช้ชื่อ OS: "${osIface}"`);
  MY_IFACE = osIface;
} else {
  console.log(`✅ ใช้ tshark interface index: ${MY_IFACE} (OS name: ${osIface})`);
}

console.log("=========================================");
console.log(`🖥️  Target IP  : ${TARGET_IP}`);
console.log(`🌐 OS Iface   : ${osIface}`);
console.log(`📡 TShark Idx : ${MY_IFACE}`);
console.log("=========================================");

// ====================================================================
// 📁 Log File
// ====================================================================
let globalPacketSeq = 0;
let fileBuffer = "";

const LOG_DIR  = path.join(__dirname, "logs");
const LOG_FILE = path.join(LOG_DIR, "packet_history.csv");

if (!fs.existsSync(LOG_DIR)) fs.mkdirSync(LOG_DIR);
if (!fs.existsSync(LOG_FILE)) {
  fs.writeFileSync(LOG_FILE, "#,TIME,SRC,DST,PROTO,ENCRYPTION,SIZE\n");
}

// ====================================================================
// 👥 Users DB (In-Memory)
// ====================================================================
const USERS = {
  admin:   { password: "123", role: "admin" },
  user1:   { password: "123", role: "user" },
  user2:   { password: "123", role: "user" },
  user3:   { password: "123", role: "user" },
  Tony111: { password: "123", role: "user" },
};

// ====================================================================
// 🔐 Middleware
// ====================================================================
function isAdmin(req, res, next) {
  if (req.headers["role"] === "admin") return next();
  res.status(403).json({ success: false, message: "Admin only" });
}

// ====================================================================
// 🔧 HELPER: ดึง IP จริงของ client (รองรับ proxy)
// ====================================================================
function getClientIP(req) {
  const forwarded = req.headers["x-forwarded-for"];
  if (forwarded) {
    // x-forwarded-for อาจมีหลาย IP คั่นด้วย comma → เอาตัวแรก
    return forwarded.split(",")[0].trim().replace(/^::ffff:/, "");
  }
  return (req.socket.remoteAddress || "").replace(/^::ffff:/, "");
}

// ====================================================================
// 🔐 API — Login
// ====================================================================
app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const user = USERS[username];
  if (user && user.password === password) {
    const clientIp = getClientIP(req);
    console.log(`✅ Login OK: [${username}] role=${user.role} | clientIP=${clientIp}`);
    res.json({ success: true, role: user.role, username, detectedIp: clientIp });
  } else {
    console.warn(`❌ Login FAIL: [${username}]`);
    res.status(401).json({ success: false, message: "Username หรือ Password ไม่ถูกต้อง" });
  }
});

// ====================================================================
// 👥 API — Users CRUD
// ====================================================================
app.get("/users", isAdmin, (req, res) => {
  res.json(Object.keys(USERS).map((u) => ({ username: u, role: USERS[u].role })));
});

app.post("/users", isAdmin, (req, res) => {
  const { username, password, role } = req.body;
  if (!username || !password || !role)
    return res.status(400).json({ success: false, message: "ข้อมูลไม่ครบ" });
  if (USERS[username])
    return res.status(409).json({ success: false, message: `Username "${username}" มีอยู่แล้ว` });
  USERS[username] = { password, role };
  console.log(`✅ Added user: [${username}] role=${role}`);
  res.json({ success: true, message: `เพิ่มผู้ใช้ "${username}" สำเร็จ` });
});

app.delete("/users/:username", isAdmin, (req, res) => {
  const { username } = req.params;
  if (username === "admin")
    return res.status(403).json({ success: false, message: "ไม่สามารถลบ admin ได้" });
  if (!USERS[username])
    return res.status(404).json({ success: false, message: `ไม่พบผู้ใช้ "${username}"` });
  delete USERS[username];
  console.log(`🗑️ Deleted user: [${username}]`);
  res.json({ success: true, message: `ลบผู้ใช้ "${username}" สำเร็จ` });
});

// ====================================================================
// 🚀 TShark — Packet Capture
// ====================================================================
let packetBuffer = [];
let tsharkProcess = null;

async function startCapture() {
  if (tsharkProcess) {
    console.log("⚠️ TShark กำลังทำงานอยู่แล้ว");
    return;
  }

  const subnetBase = TARGET_IP.split(".").slice(0, 3).join(".") + ".0/24";
  console.log(`🚀 เริ่ม Capture | Interface: ${MY_IFACE} | Filter: net ${subnetBase}`);

  const args = [
    "-i", MY_IFACE,
    "-n",
    "-f", `net ${subnetBase}`,
    "-T", "fields",
    "-e", "ip.src",
    "-e", "ip.dst",
    "-e", "ip.proto",
    "-e", "frame.len",
    "-e", "tcp.srcport",
    "-e", "tcp.dstport",
    "-e", "udp.srcport",
    "-e", "udp.dstport",
    "-e", "tls.record.version",
    "-E", "separator=|",
    "-l",
  ];

  console.log("▶️ TShark cmd:", TSHARK_PATH, args.join(" "));

  tsharkProcess = spawn(TSHARK_PATH, args);

  tsharkProcess.stdout.on("data", (data) => {
    const lines = data.toString().split(/\r?\n/);
    lines.forEach((line) => {
      line = line.trim();
      if (!line) return;

      const parts = line.split("|");
      if (parts.length < 4 || !parts[0]) return;

      const srcIP    = parts[0].trim();
      const dstIP    = parts[1].trim();
      const protoNum = parts[2].trim();
      const frameLen = parseInt(parts[3].trim() || "0");

      // ✅ FIX: แยก tcp port และ udp port อย่างชัดเจน
      const tcpSport = (parts[4] || "").trim();
      const tcpDport = (parts[5] || "").trim();
      const udpSport = (parts[6] || "").trim();
      const udpDport = (parts[7] || "").trim();
      const tlsHex   = parts[8] ? parts[8].split(",")[0].trim() : "";

      // ข้ามถ้า IP ไม่ถูกต้อง
      if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(srcIP)) return;

      let protoName  = "OTHER";
      let encryption = "None";

      if (protoNum === "6") {
        // TCP — ใช้ tcpSport / tcpDport เท่านั้น
        const sp = tcpSport;
        const dp = tcpDport;

        if (dp === "443" || sp === "443") {
          protoName = "HTTPS";
          if      (tlsHex.includes("0304")) encryption = "TLS 1.3";
          else if (tlsHex.includes("0303")) encryption = "TLS 1.2";
          else if (tlsHex.includes("0302")) encryption = "TLS 1.1";
          else if (tlsHex.includes("0301")) encryption = "TLS 1.0";
          else if (tlsHex.includes("0300")) encryption = "SSL 3.0";
          else encryption = "Encrypted";
        }
        else if (dp === "80"  || sp === "80")  protoName = "HTTP";
        else if (dp === "22"  || sp === "22")  { protoName = "SSH"; encryption = "Encrypted (SSH)"; }
        else protoName = "TCP";

      } else if (protoNum === "17") {
        // UDP — ใช้ udpSport / udpDport เท่านั้น
        const sp = udpSport;
        const dp = udpDport;
        protoName = (dp === "53" || sp === "53") ? "DNS" : "UDP";

      } else if (protoNum === "1") {
        protoName = "ICMP";
      }

      const pktObj = {
        src:        srcIP,
        dst:        dstIP,
        protocol:   protoName,
        encryption: encryption,
        size:       parseFloat((frameLen / 1024).toFixed(3)),
        rawSize:    frameLen,
        time:       new Date().toLocaleTimeString("th-TH"),
      };

      packetBuffer.push(pktObj);
      globalPacketSeq++;
      fileBuffer += `${globalPacketSeq},${pktObj.time},${pktObj.src},${pktObj.dst},${pktObj.protocol},${pktObj.encryption},${pktObj.size}\n`;
    });
  });

  tsharkProcess.stderr.on("data", (data) => {
    const msg = data.toString().trim();
    if (msg && !msg.match(/^(Capturing on|capture|Warning: interface)/i)) {
      console.warn("⚠️ TShark STDERR:", msg);
    } else if (msg) {
      console.log("ℹ️ TShark:", msg);
    }
  });

  tsharkProcess.on("error", (err) => {
    console.error("❌ TShark spawn error:", err.message);
    if (err.code === "EACCES" || err.message.includes("permission")) {
      console.error("🔒 ขาด Permission — กรุณารัน Node.js ในฐานะ Administrator");
    }
    tsharkProcess = null;
  });

  tsharkProcess.on("close", (code) => {
    console.log(`🛑 TShark ปิดแล้ว (exit code: ${code})`);
    if (code !== 0 && code !== null) {
      console.error("❌ TShark exit ผิดปกติ — อาจขาด permission หรือ interface ผิด");
    }
    tsharkProcess = null;
  });
}

function stopCapture() {
  if (tsharkProcess) {
    tsharkProcess.kill();
    tsharkProcess = null;
    console.log("🛑 หยุด Capture แล้ว");
  }
}

// ====================================================================
// 📡 Broadcast Packets (RBAC)
// admin → เห็นทุก packet
// user  → เห็นเฉพาะ packet ที่ src หรือ dst ตรงกับ IP ตัวเอง
// ====================================================================
setInterval(() => {
  if (packetBuffer.length === 0) return;

  const pkt    = packetBuffer.shift();
  const pktSrc = (pkt.src || "").trim();
  const pktDst = (pkt.dst || "").trim();

  io.sockets.sockets.forEach((socket) => {
    if (!socket.data?.isStreaming) return;

    const { role, myIp } = socket.data;

    // ── ADMIN: เห็นทุก packet ──
    if (role === "admin") {
      socket.emit("packet-stream", pkt);
      return;
    }

    // ── USER: เห็นเฉพาะ packet ที่มี IP ตัวเองเป็น src หรือ dst ──
    if (role === "user" && myIp) {
      const myIpClean = myIp.trim();
      const match = pktSrc === myIpClean || pktDst === myIpClean;

      // ✅ DEBUG LOG — ดู console เพื่อตรวจสอบ
      if (pkt.protocol === "HTTP" || pkt.protocol === "HTTPS") {
        console.log(`🔍 [${pkt.protocol}] user=${myIpClean} | ${pktSrc}→${pktDst} | match=${match}`);
      }

      if (match) {
        socket.emit("packet-stream", pkt);
      }
    }
  });

  if (packetBuffer.length > 500) packetBuffer.splice(0, 200);
}, 50);

// ====================================================================
// 💾 Write Log File
// ====================================================================
setInterval(() => {
  if (!fileBuffer) return;
  const buf = fileBuffer;
  fileBuffer = "";
  fs.appendFile(LOG_FILE, buf, (err) => {
    if (err) console.error("❌ เขียน log ผิดพลาด:", err);
  });
}, 1000);

// ====================================================================
// 🔌 Socket.io
// ====================================================================
io.on("connection", (socket) => {
  const role = socket.handshake.query.role || "unknown";

  // ✅ FIX: ดึง IP จาก socket โดยรองรับ ::ffff: prefix และ proxy
  const rawSocketIp = socket.handshake.address || "";
  const socketIp    = rawSocketIp.replace(/^::ffff:/, "").trim();

  // ✅ FIX: เชื่อ queryIp (จาก /login detectedIp) เป็นหลัก
  //         เพราะ /login ดักจับ remoteAddress ตอน HTTP handshake ซึ่งถูกต้องกว่า
  const queryIp = (socket.handshake.query.myIp || "").replace(/^::ffff:/, "").trim();

  // ใช้ queryIp ก่อน ถ้าไม่มีค่อย fallback ไป socketIp
  const myIp = queryIp || (socketIp !== "127.0.0.1" && socketIp !== "::1" ? socketIp : "");

  socket.data = { role, myIp, isStreaming: false };
  console.log(`🔌 Connected | role=${role} | queryIp=${queryIp} | socketIp=${socketIp} | usedIP=${myIp} | id=${socket.id.slice(0,8)}`);

  socket.on("control-engine", (cmd) => {
    console.log(`🎮 control-engine: ${cmd} | role=${role} | myIp=${myIp} | id=${socket.id}`);
    if (cmd === "start") {
      socket.data.isStreaming = true;
      startCapture();
    } else {
      socket.data.isStreaming = false;
      const anyStreaming = [...io.sockets.sockets.values()].some(
        (s) => s.id !== socket.id && s.data?.isStreaming
      );
      if (!anyStreaming) stopCapture();
    }
  });

  socket.on("disconnect", () => {
    console.log(`🔴 Disconnected | role=${role} | myIp=${myIp} | id=${socket.id}`);
    setTimeout(() => {
      const anyStreaming = [...io.sockets.sockets.values()].some((s) => s.data?.isStreaming);
      if (!anyStreaming && tsharkProcess) stopCapture();
    }, 1000);
  });
});

// ====================================================================
// 🚀 Start
// ====================================================================
server.listen(PORT, "0.0.0.0", () => {
  console.log(`\n🚀 SEC.IO Backend Ready! | http://0.0.0.0:${PORT}`);
  console.log(`📋 Routes: POST /login | GET,POST /users | DELETE /users/:username\n`);
});