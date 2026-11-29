require("dotenv").config();

const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";
const TWITCH_CHANNEL = process.env.TWITCH_CHANNEL || "kachelytv";
const SITE_HOST = process.env.SITE_HOST || "localhost";

if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 12) {
  console.error("Set ADMIN_PASSWORD to a unique password of at least 12 characters.");
  process.exit(1);
}
if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error("Set SESSION_SECRET to a random secret of at least 32 characters.");
  process.exit(1);
}

app.set("trust proxy", 1);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'"],
      imgSrc: ["'self'", "data:"],
      frameSrc: ["https://player.twitch.tv"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: null
    }
  }
}));
app.use(express.urlencoded({ extended: false, limit: "10kb" }));
app.use(session({
  name: "kachely.sid",
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 4
  }
  // For production with multiple instances, replace MemoryStore with a persistent session store.
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: "Слишком много попыток. Попробуйте позже."
});

function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function requireAdmin(req, res, next) {
  if (req.session && req.session.isAdmin === true) return next();
  return res.redirect("/control");
}

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.get("/config.js", (req, res) => {
  res.type("application/javascript").send(
    `window.KACHELY_CONFIG = ${JSON.stringify({
      channel: TWITCH_CHANNEL,
      parent: SITE_HOST
    })};`
  );
});

app.get("/control", (req, res) => {
  if (req.session && req.session.isAdmin === true) {
    return res.sendFile(path.join(__dirname, "public", "admin.html"));
  }
  res.sendFile(path.join(__dirname, "public", "login.html"));
});

app.post("/control/login", loginLimiter, (req, res, next) => {
  const password = req.body.password || "";
  if (!safeEqual(password, ADMIN_PASSWORD)) {
    return res.status(401).sendFile(path.join(__dirname, "public", "login-error.html"));
  }
  req.session.regenerate((err) => {
    if (err) return next(err);
    req.session.isAdmin = true;
    res.redirect("/control");
  });
});

app.post("/control/logout", requireAdmin, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("kachely.sid");
    res.redirect("/");
  });
});

app.use(express.static(path.join(__dirname, "public"), { index: false }));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).send("Внутренняя ошибка сервера.");
});

app.listen(PORT, () => {
  console.log(`Kachely Live is running on port ${PORT}`);
});