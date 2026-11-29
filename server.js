
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const crypto = require("crypto");
const { createClient } = require("@supabase/supabase-js");

const app = express();
const PORT = process.env.PORT || 3000;

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";
const TWITCH_CHANNEL = process.env.TWITCH_CHANNEL || "kachelytv";
const SITE_HOST = process.env.SITE_HOST || "localhost";

const supabase =
  process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY
    ? createClient(
        process.env.SUPABASE_URL,
        process.env.SUPABASE_SERVICE_ROLE_KEY
      )
    : null;

if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 12) {
  console.error("Set ADMIN_PASSWORD to at least 12 characters.");
  process.exit(1);
}

if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error("Set SESSION_SECRET to at least 32 characters.");
  process.exit(1);
}

app.set("trust proxy", 1);

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        scriptSrc: ["'self'"],
        imgSrc: ["'self'", "data:", "https:"],
        frameSrc: [
          "https://player.twitch.tv",
          "https://www.youtube.com",
          "https://www.youtube-nocookie.com",
          "https://www.streamway.io"
        ],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        upgradeInsecureRequests: null
      }
    }
  })
);

app.use(express.urlencoded({ extended: false, limit: "10kb" }));
app.use(express.json({ limit: "10kb" }));

app.use(
  session({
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
  })
);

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
  return res.status(401).json({ error: "Требуется вход администратора." });
}

function getYouTubeUrl(value) {
  try {
    const url = new URL(value);
    const host = url.hostname.replace(/^www\./, "");
    let id = "";

    if (host === "youtu.be") {
      id = url.pathname.slice(1);
    } else if (
      host === "youtube.com" ||
      host === "m.youtube.com" ||
      host === "youtube-nocookie.com"
    ) {
      if (url.pathname === "/watch") {
        id = url.searchParams.get("v") || "";
      } else {
        const match = url.pathname.match(/^\/(shorts|embed|live)\/([^/?]+)/);
        if (match) id = match[2];
      }
    }

    if (!/^[a-zA-Z0-9_-]{11}$/.test(id)) return null;

    return `https://www.youtube.com/watch?v=${id}`;
  } catch {
    return null;
  }
}

function requireSupabase(req, res, next) {
  if (!supabase) {
    return res.status(503).json({
      error: "База данных пока не подключена."
    });
  }
  next();
}

// Получение опубликованных видео
app.get("/api/videos", requireSupabase, async (req, res) => {
  const { data, error } = await supabase
    .from("videos")
    .select("id, youtube_url, created_at")
    .order("created_at", { ascending: false });

  if (error) {
    console.error(error);
    return res.status(500).json({ error: "Не удалось загрузить видео." });
  }

  res.json(data);
});

// Публикация видео — только для администратора
app.post(
  "/api/videos",
  requireAdmin,
  requireSupabase,
  async (req, res) => {
    const youtubeUrl = getYouTubeUrl(req.body.youtube_url || "");

    if (!youtubeUrl) {
      return res.status(400).json({
        error: "Введи корректную ссылку на YouTube-видео."
      });
    }

    const { data, error } = await supabase
      .from("videos")
      .insert([{ youtube_url: youtubeUrl }])
      .select("id, youtube_url, created_at")
      .single();

    if (error) {
      console.error(error);
      return res.status(500).json({
        error: "Не удалось сохранить видео."
      });
    }

    res.status(201).json({
      message: "Видео опубликовано!",
      video: data
    });
  }
);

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
    return res
      .status(401)
      .sendFile(path.join(__dirname, "public", "login-error.html"));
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
