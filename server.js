const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const cors = require("cors");
const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");
const os = require("os");

const app = express();
app.use(cors());
app.use(express.json());

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: "*" } });

// --- ระบุ Path ของ TShark ---
const TSHARK_PATH = "C:\\Program Files\\Wireshark\\tshark.exe";

if (!fs.existsSync(TSHARK_PATH)) {
  console.error("❌ CRITICAL ERROR: ไม่พบไฟล์ tshark.exe ที่", TSHARK_PATH);
  console.error("👉 กรุณาติดตั้ง Wireshark หรือแก้ไข TSHARK_PATH ให้ถูกต้อง");
}

let packetBuffer = [];
let tsharkProcess = null;

// ====================================================================
// 🖥️ ดึง IP จริงของเครื่อง Server
// ====================================================================
function getLocalIPs() {
  const nets = os.networkInterfaces();
  const results = [];
  const skipKeywords = ["loopback", "bluetooth", "zerotier", "virtualbox", "vmware"];

  for (const name of Object.keys(nets)) {
    const lowerName = name.toLowerCase();
    if (skipKeywords.some((kw) => lowerName.includes(kw))) continue;
    for (const net of nets[name]) {
      if (net.family === "IPv4" && !net.internal) {
        results.push({ ip: net.address, iface: name });
      }
    }
  }
  return results;
}

const localNets = getLocalIPs();
if (localNets.length === 0) {
  console.error("❌ ไม่พบ Network Interface ที่ใช้งานได้ กรุณาตรวจสอบการเชื่อมต่อ");
  process.exit(1);
}

const MY_IP = localNets[0].ip;
const MY_IFACE = localNets[0].iface;

console.log("=========================================");
console.log(`🖥️  Server IP   : ${MY_IP}`);
console.log(`🌐 Interface   : ${MY_IFACE}`);
if (localNets.length > 1) {
  console.log(
    `ℹ️  พบ Interface อื่น: ${localNets.slice(1).map((n) => `${n.iface} (${n.ip})`).join(", ")}`
  );
}
console.log("=========================================");

// ====================================================================
// 📁 ระบบบันทึก Log
// ====================================================================
let globalPacketSeq = 0;
let fileBuffer = "";

const LOG_DIR = path.join(__dirname, "logs");
const LOG_FILE = path.join(LOG_DIR, "packet_history.csv");

if (!fs.existsSync(LOG_DIR)) fs.mkdirSync(LOG_DIR);
if (!fs.existsSync(LOG_FILE)) {
  fs.writeFileSync(LOG_FILE, "#,TIME,SRC,DST,PROTO,ENCRYPTION,SIZE\n");
}

// ====================================================================
// 👥 ฐานข้อมูล Users (In-Memory)
// ====================================================================
const USERS = {
  admin:   { password: "123", role: "admin" },
  user1:   { password: "123", role: "user" },
  user2:   { password: "123", role: "user" },
  user3:   { password: "123", role: "user" },
  Tony111: { password: "123", role: "user" },
};

// ====================================================================
// 🔐 Middleware — ตรวจสอบ Admin
// ====================================================================
function isAdmin(req, res, next) {
  const role = req.headers["role"];
  if (role === "admin") {
    next();
  } else {
    res.status(403).json({ success: false, message: "Admin only" });
  }
}

// ====================================================================
// 🔐 API — Login
// ====================================================================
app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const user = USERS[username];

  if (user && user.password === password) {
    console.log(`✅ Login OK: [${username}] role=${user.role}`);
    res.json({
      success: true,
      role: user.role,
      username: username,
      detectedIp: req.socket.remoteAddress,
    });
  } else {
    res.status(401).json({ success: false, message: "Username หรือ Password ไม่ถูกต้อง" });
  }
});

// ====================================================================
// 👥 API — Users CRUD
// ====================================================================

// GET /users — ดึงรายชื่อทั้งหมด (admin only)
app.get("/users", isAdmin, (req, res) => {
  const userList = Object.keys(USERS).map((username) => ({
    username,
    role: USERS[username].role,
  }));
  res.json(userList);
});

// POST /users — เพิ่ม user ใหม่ (admin only)
app.post("/users", isAdmin, (req, res) => {
  const { username, password, role } = req.body;

  if (!username || !password || !role) {
    return res.status(400).json({ success: false, message: "กรุณากรอกข้อมูลให้ครบ (username, password, role)" });
  }

  if (USERS[username]) {
    return res.status(409).json({ success: false, message: `Username "${username}" มีอยู่แล้ว` });
  }

  USERS[username] = { password, role };
  console.log(`✅ Added user: [${username}] role=${role}`);
  res.json({ success: true, message: `เพิ่มผู้ใช้ "${username}" สำเร็จ` });
});

// DELETE /users/:username — ลบ user (admin only)
app.delete("/users/:username", isAdmin, (req, res) => {
  const { username } = req.params;

  if (username === "admin") {
    return res.status(403).json({ success: false, message: "ไม่สามารถลบ admin ได้" });
  }

  if (!USERS[username]) {
    return res.status(404).json({ success: false, message: `ไม่พบผู้ใช้ "${username}"` });
  }

  delete USERS[username];
  console.log(`🗑️ Deleted user: [${username}]`);
  res.json({ success: true, message: `ลบผู้ใช้ "${username}" สำเร็จ` });
});

// ====================================================================
// 🚀 TShark — Packet Capture
// ====================================================================
async function startCapture() {
  if (tsharkProcess) {
    console.log("⚠️ TShark กำลังทำงานอยู่แล้ว");
    return;
  }

  console.log(`🚀 เริ่ม Capture บน Interface "${MY_IFACE}" | Filter IP: ${MY_IP}`);

  tsharkProcess = spawn(TSHARK_PATH, [
    "-i", MY_IFACE,
    "-n",
    "-f", `host ${MY_IP}`,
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
    "-E", "separator=;",
  ]);

  tsharkProcess.stdout.on("data", (data) => {
    const lines = data.toString().split(/\r?\n/);
    lines.forEach((line) => {
      const parts = line.split(";");
      if (parts.length >= 4 && parts[0]) {
        const protoNum = parts[2];
        const port = parts[4] || parts[5] || parts[6] || parts[7];
        const tlsVerHex = parts[8] ? parts[8].split(",")[0].trim() : "";

        let protoName = "OTHER";
        let encryption = "None";

        if (protoNum === "6") {
          if (port === "443") {
            protoName = "HTTPS";
            if      (tlsVerHex.includes("0304")) encryption = "TLS 1.3";
            else if (tlsVerHex.includes("0303")) encryption = "TLS 1.2";
            else if (tlsVerHex.includes("0302")) encryption = "TLS 1.1";
            else if (tlsVerHex.includes("0301")) encryption = "TLS 1.0";
            else if (tlsVerHex.includes("0300")) encryption = "SSL 3.0";
            else encryption = "Encrypted";
          } else if (port === "80")  { protoName = "HTTP"; }
          else if (port === "22")  { protoName = "SSH"; encryption = "Encrypted (SSH)"; }
          else                     { protoName = "TCP"; }
        } else if (protoNum === "17") {
          protoName = port === "53" ? "DNS" : "UDP";
        } else if (protoNum === "1") {
          protoName = "ICMP";
        }

        const pktObj = {
          src:        parts[0],
          dst:        parts[1],
          protocol:   protoName,
          encryption: encryption,
          size:       parseFloat((parseInt(parts[3] || 0) / 1024).toFixed(3)),
          rawSize:    parseInt(parts[3] || 0),
          time:       new Date().toLocaleTimeString(),
        };

        packetBuffer.push(pktObj);

        globalPacketSeq++;
        const displayEnc = pktObj.encryption === "None" ? "ไม่เข้ารหัส" : pktObj.encryption;
        fileBuffer += `${globalPacketSeq},${pktObj.time},${pktObj.src},${pktObj.dst},${pktObj.protocol},${displayEnc},${pktObj.size} KB\n`;
      }
    });
  });

  tsharkProcess.stderr.on("data", (data) => {
    const msg = data.toString().trim();
    if (msg && !msg.startsWith("Capturing on")) {
      console.warn("⚠️ TShark:", msg);
    }
  });

  tsharkProcess.on("error", (err) => {
    console.error("❌ TShark Process Error:", err.message);
    tsharkProcess = null;
  });

  tsharkProcess.on("close", () => {
    console.log("🛑 TShark ปิดการทำงานแล้ว");
    tsharkProcess = null;
  });
}

// ====================================================================
// 📡 ปล่อย Packet ตามสิทธิ์ (RBAC)
// ====================================================================
setInterval(() => {
  if (packetBuffer.length > 0) {
    const pkt = packetBuffer.shift();
    io.sockets.sockets.forEach((socket) => {
      if (socket.data?.isStreaming) {
        const { role, myIp } = socket.data;
        const ipList = myIp ? myIp.split(",") : [];

        if (
          role === "admin" ||
          (role === "user" && ipList.some((ip) => pkt.src === ip || pkt.dst === ip))
        ) {
          socket.emit("packet-stream", pkt);
        }
      }
    });
    if (packetBuffer.length > 300) packetBuffer.splice(0, 100);
  }
}, 200);

// ====================================================================
// 💾 เขียน Log ลงไฟล์
// ====================================================================
setInterval(() => {
  if (fileBuffer.length > 0) {
    const buf = fileBuffer;
    fileBuffer = "";
    fs.appendFile(LOG_FILE, buf, (err) => {
      if (err) console.error("❌ เขียนไฟล์ Log ผิดพลาด:", err);
    });
  }
}, 1000);

// ====================================================================
// 🔌 Socket.io
// ====================================================================
io.on("connection", (socket) => {
  socket.data = {
    role:        socket.handshake.query.role  || "unknown",
    myIp:        socket.handshake.query.myIp  || "",
    isStreaming: false,
  };
  console.log(`🔌 Connected: role=${socket.data.role} | ip=${socket.data.myIp}`);

  socket.on("control-engine", (cmd) => {
    socket.data.isStreaming = cmd === "start";
    if (cmd === "start") startCapture();
  });

  socket.on("disconnect", () => {
    console.log(`🔴 Disconnected: role=${socket.data.role}`);
  });
});

// ====================================================================
// 🚀 Start Server
// ====================================================================
server.listen(5000, "0.0.0.0", () => {
  console.log("🚀 SEC.IO Backend Ready! | Port: 5000");
  console.log("📋 Routes: POST /login | GET /users | POST /users | DELETE /users/:username");
});