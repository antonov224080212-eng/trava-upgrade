

const express = require('express');
const crypto = require('crypto');
const Database = require('better-sqlite3');
const { Telegraf, Markup } = require('telegraf');

const app = express();
app.use(express.json({ limit: '20kb' }));
app.use(express.static('public'));

const db = new Database(process.env.DATABASE_PATH || 'trava.sqlite');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT,
  balance INTEGER NOT NULL DEFAULT 0,
  subscribed_reward INTEGER NOT NULL DEFAULT 0,
  daily_claim TEXT
);

CREATE TABLE IF NOT EXISTS ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT,
  amount INTEGER,
  reason TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS upgrades (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT,
  chance INTEGER,
  success INTEGER,
  reward TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

const BOT_TOKEN = process.env.BOT_TOKEN || '';
const BOT_USERNAME = process.env.BOT_USERNAME || '';
const CHANNEL_ID = process.env.CHANNEL_ID || '@travanftchannel';
const CHANNEL_URL = process.env.CHANNEL_URL || 'https://t.me/travanftchannel';
const APP_URL = process.env.APP_URL || 'https://trava-upgrade.onrender.com';

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const bot = BOT_TOKEN ? new Telegraf(BOT_TOKEN) : null;

// Временные сессии администратора
const adminSessions = new Map();
const adminAttempts = new Map();

const ADMIN_SESSION_TIME = 30 * 60 * 1000;
const ADMIN_ATTEMPT_WINDOW = 15 * 60 * 1000;
const ADMIN_MAX_ATTEMPTS = 5;

function safeEqual(a, b) {
  const first = Buffer.from(String(a));
  const second = Buffer.from(String(b));

  if (first.length !== second.length) return false;

  return crypto.timingSafeEqual(first, second);
}

function verifyTelegram(initData) {
  if (!BOT_TOKEN || !initData) return null;

  try {
    const params = new URLSearchParams(initData);
    const hash = params.get('hash');

    if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) return null;

    params.delete('hash');

    const dataCheck = [...params.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, value]) => `${key}=${value}`)
      .join('\n');

    const secret = crypto
      .createHmac('sha256', 'WebAppData')
      .update(BOT_TOKEN)
      .digest();

    const expected = crypto
      .createHmac('sha256', secret)
      .update(dataCheck)
      .digest('hex');

    if (!safeEqual(hash.toLowerCase(), expected)) return null;

    const authDate = Number(params.get('auth_date') || 0);
    const now = Math.floor(Date.now() / 1000);

    if (!authDate || authDate > now + 60 || now - authDate > 86400) {
      return null;
    }

    return JSON.parse(params.get('user') || 'null');
  } catch {
    return null;
  }
}

function auth(req, res, next) {
  const authorization = req.get('authorization') || '';

  const initData =
    req.get('x-telegram-init-data') ||
    (authorization.startsWith('tma ')
      ? authorization.slice(4)
      : '');

  const user = verifyTelegram(initData);

  if (!user || !user.id) {
    return res.status(401).json({
      error: 'Открой приложение через Telegram-бота.'
    });
  }

  req.tgUser = user;

  db.prepare(`
    INSERT OR IGNORE INTO users(id, username)
    VALUES(?, ?)
  `).run(String(user.id), user.username || '');

  db.prepare(`
    UPDATE users SET username=? WHERE id=?
  `).run(user.username || '', String(user.id));

  next();
}

function checkAdminPassword(password) {
  if (!ADMIN_PASSWORD) return false;
  if (typeof password !== 'string') return false;

  return safeEqual(password, ADMIN_PASSWORD);
}

function createAdminSession() {
  const token = crypto.randomBytes(32).toString('hex');

  adminSessions.set(token, Date.now() + ADMIN_SESSION_TIME);

  return token;
}

function adminSession(req, res, next) {
  const token = req.get('x-admin-session') || '';
  const expiresAt = adminSessions.get(token);

  if (!token || !expiresAt || expiresAt < Date.now()) {
    adminSessions.delete(token);

    return res.status(401).json({
      error: 'Сессия администратора истекла. Войди снова.'
    });
  }

  next();
}

function addTrava(userId, amount, reason) {
  const result = db.prepare(`
    UPDATE users SET balance = balance + ? WHERE id = ?
  `).run(amount, String(userId));

  if (result.changes !== 1) {
    throw new Error('Игрок не найден.');
  }

  db.prepare(`
    INSERT INTO ledger(user_id, amount, reason)
    VALUES(?, ?, ?)
  `).run(String(userId), amount, reason);
}

app.get('/api/config', (req, res) => {
  res.json({
    channelUrl: CHANNEL_URL,
    botUsername: BOT_USERNAME
  });
});

app.get('/api/me', auth, (req, res) => {
  const user = db.prepare(`
    SELECT id, username, balance, subscribed_reward, daily_claim
    FROM users WHERE id=?
  `).get(String(req.tgUser.id));

  res.json({
    ...user,
    isAdmin: false
  });
});

/* Вход администратора по паролю */
app.post('/api/admin/verify', (req, res) => {
  const ip = req.ip || 'unknown';
  const now = Date.now();

  let attempt = adminAttempts.get(ip);

  if (!attempt || now - attempt.time > ADMIN_ATTEMPT_WINDOW) {
    attempt = { count: 0, time: now };
  }

  if (attempt.count >= ADMIN_MAX_ATTEMPTS) {
    return res.status(429).json({
      error: 'Слишком много попыток. Попробуй позже.'
    });
  }

  if (!ADMIN_PASSWORD) {
    return res.status(503).json({
      error: 'Пароль администратора не настроен в Render.'
    });
  }

  if (!checkAdminPassword(req.body.password)) {
    attempt.count++;
    adminAttempts.set(ip, attempt);

    return res.status(401).json({
      error: 'Неверный пароль.'
    });
  }

  adminAttempts.delete(ip);

  const session = createAdminSession();

  res.json({
    ok: true,
    session
  });
});

/* Начисление виртуальных TRAVA по username */
app.post('/api/admin/add', adminSession, (req, res) => {
  const username = String(req.body.username || '')
    .trim()
    .replace(/^@/, '')
    .toLowerCase();

  const amount = Number(req.body.amount);

  if (!/^[a-zA-Z0-9_]{5,32}$/.test(username)) {
    return res.status(400).json({
      error: 'Проверь Telegram username.'
    });
  }

  if (
    !Number.isSafeInteger(amount) ||
    amount < 1 ||
    amount > 100000
  ) {
    return res.status(400).json({
      error: 'Количество должно быть от 1 до 100000.'
    });
  }

  const player = db.prepare(`
    SELECT id FROM users
    WHERE lower(username) = ?
  `).get(username);

  if (!player) {
    return res.status(404).json({
      error: 'Игрок не найден. Он должен открыть приложение.'
    });
  }

  try {
    const transaction = db.transaction(() => {
      addTrava(player.id, amount, 'Admin credit');
    });

    transaction();

    res.json({
      ok: true,
      message: `Начислено ${amount} TRAVA игроку @${username}.`
    });
  } catch {
    res.status(500).json({
      error: 'Не удалось начислить TRAVA.'
    });
  }
});

/* Бонус за подписку */
app.post('/api/claim-subscription', auth, async (req, res) => {
  if (!bot) {
    return res.status(503).json({
      error: 'Бот не настроен.'
    });
  }

  try {
    const member = await bot.telegram.getChatMember(
      CHANNEL_ID,
      req.tgUser.id
    );

    const subscribed =
      ['creator', 'administrator', 'member'].includes(member.status) ||
      (member.status === 'restricted' && member.is_member);

    if (!subscribed) {
      return res.status(403).json({
        error: 'Сначала подпишись на канал.'
      });
    }

    const user = db.prepare(
      'SELECT subscribed_reward FROM users WHERE id=?'
    ).get(String(req.tgUser.id));

    if (user.subscribed_reward) {
      return res.json({
        ok: true,
        already: true
      });
    }

    const transaction = db.transaction(() => {
      db.prepare(
        'UPDATE users SET subscribed_reward=1 WHERE id=?'
      ).run(String(req.tgUser.id));

      addTrava(req.tgUser.id, 5, 'Channel subscription reward');
    });

    transaction();

    res.json({
      ok: true,
      amount: 5
    });
  } catch {
    res.status(400).json({
      error: 'Не удалось проверить подписку. Проверь права бота в канале.'
    });
  }
});

/* Ежедневный бонус */
app.post('/api/daily', auth, (req, res) => {
  const today = new Date().toISOString().slice(0, 10);

  const user = db.prepare(
    'SELECT daily_claim FROM users WHERE id=?'
  ).get(String(req.tgUser.id));

  if (user.daily_claim === today) {
    return res.status(409).json({
      error: 'Сегодня бонус уже получен.'
    });
  }

  const amount = [1, 3, 5][crypto.randomInt(0, 3)];

  const transaction = db.transaction(() => {
    const result = db.prepare(`
      UPDATE users SET daily_claim=?
      WHERE id=? AND (daily_claim IS NULL OR daily_claim != ?)
    `).run(today, String(req.tgUser.id), today);

    if (result.changes !== 1) {
      throw new Error('Бонус уже получен.');
    }

    addTrava(req.tgUser.id, amount, 'Daily free reward');
  });

  try {
    transaction();

    res.json({
      ok: true,
      amount
    });
  } catch {
    res.status(409).json({
      error: 'Бонус уже получен.'
    });
  }
});

/* Бесплатный демонстрационный апгрейд */
app.post('/api/upgrade', auth, (req, res) => {
  const chance = Number(req.body.chance);

  if (
    !Number.isInteger(chance) ||
    chance < 5 ||
    chance > 100 ||
    chance % 5 !== 0
  ) {
    return res.status(400).json({
      error: 'Выбери значение от 5 до 100 с шагом 5.'
    });
  }

  const success = crypto.randomInt(1, 101) <= chance;
  const reward = success ? 'Уровень улучшен' : 'Без улучшения';

  db.prepare(`
    INSERT INTO upgrades(user_id, chance, success, reward)
    VALUES(?, ?, ?, ?)
  `).run(
    String(req.tgUser.id),
    chance,
    success ? 1 : 0,
    reward
  );

  res.json({
    ok: true,
    success,
    reward,
    chance
  });
});

app.get('/api/history', auth, (req, res) => {
  const history = db.prepare(`
    SELECT amount, reason, created_at
    FROM ledger
    WHERE user_id=?
    ORDER BY id DESC
    LIMIT 20
  `).all(String(req.tgUser.id));

  res.json(history);
});

if (bot) {
  bot.start(ctx => {
    ctx.reply(
      'Добро пожаловать в GREEN UPGRADE 🌿',
      Markup.inlineKeyboard([
        Markup.button.webApp('Открыть приложение', APP_URL)
      ])
    );
  });

  bot.launch().catch(console.error);
}

app.listen(
  Number(process.env.PORT || 3000),
  () => console.log('GREEN UPGRADE server started')
);

process.once('SIGINT', () => bot && bot.stop('SIGINT'));
process.once('SIGTERM', () => bot && bot.stop('SIGTERM'));
