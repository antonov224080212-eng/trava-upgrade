const express = require('express');
const crypto = require('crypto');
const Database = require('better-sqlite3');
const { Telegraf, Markup } = require('telegraf');

const app = express();
app.use(express.json());
app.use(express.static('public'));

const db = new Database('trava.sqlite');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, username TEXT, balance INTEGER NOT NULL DEFAULT 0,
  subscribed_reward INTEGER NOT NULL DEFAULT 0, daily_claim TEXT
);
CREATE TABLE IF NOT EXISTS ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, amount INTEGER,
  reason TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS upgrades (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, chance INTEGER,
  success INTEGER, reward TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

const BOT_TOKEN = process.env.BOT_TOKEN || '';
const BOT_USERNAME = process.env.BOT_USERNAME || '';
const CHANNEL_ID = process.env.CHANNEL_ID || '@travanftchannel';
const CHANNEL_URL = process.env.CHANNEL_URL || 'https://t.me/travanftchannel';
const ADMIN_IDS = (process.env.ADMIN_IDS || '').split(',').map(x => x.trim()).filter(Boolean);
const APP_URL = process.env.APP_URL || '';
const bot = BOT_TOKEN ? new Telegraf(BOT_TOKEN) : null;

function verifyTelegram(initData) {
  if (!BOT_TOKEN || !initData) return null;
  const p = new URLSearchParams(initData);
  const hash = p.get('hash');
  if (!hash) return null;
  p.delete('hash');
  const dataCheck = [...p.entries()].sort(([a],[b]) => a.localeCompare(b))
    .map(([k,v]) => `${k}=${v}`).join('\n');
  const secret = crypto.createHmac('sha256', 'WebAppData').update(BOT_TOKEN).digest();
  const expected = crypto.createHmac('sha256', secret).update(dataCheck).digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(expected))) return null;
  const authDate = Number(p.get('auth_date') || 0);
  if (!authDate || Date.now()/1000 - authDate > 86400) return null;
  try { return JSON.parse(p.get('user')); } catch { return null; }
}
function auth(req, res, next) {
  const user = verifyTelegram(req.get('x-telegram-init-data'));
  if (!user) return res.status(401).json({error:'Open this app from its Telegram bot.'});
  req.tgUser = user;
  db.prepare('INSERT OR IGNORE INTO users(id, username) VALUES(?,?)')
    .run(String(user.id), user.username || '');
  db.prepare('UPDATE users SET username=? WHERE id=?').run(user.username || '', String(user.id));
  next();
}
function isAdmin(id) { return ADMIN_IDS.includes(String(id)); }
function addTrava(userId, amount, reason) {
  db.prepare('UPDATE users SET balance=balance+? WHERE id=?').run(amount, String(userId));
  db.prepare('INSERT INTO ledger(user_id,amount,reason) VALUES(?,?,?)')
    .run(String(userId), amount, reason);
}

app.get('/api/config', (req,res) => res.json({channelUrl:CHANNEL_URL, botUsername:BOT_USERNAME}));
app.get('/api/me', auth, (req,res) => {
  const u = db.prepare('SELECT id,username,balance,subscribed_reward,daily_claim FROM users WHERE id=?')
    .get(String(req.tgUser.id));
  res.json({...u, isAdmin:isAdmin(req.tgUser.id)});
});
app.post('/api/claim-subscription', auth, async (req,res) => {
  if (!bot) return res.status(503).json({error:'Bot is not configured yet.'});
  try {
    const member = await bot.telegram.getChatMember(CHANNEL_ID, req.tgUser.id);
    const ok = ['creator','administrator','member'].includes(member.status) ||
      (member.status === 'restricted' && member.is_member);
    if (!ok) return res.status(403).json({error:'Subscribe to the channel first, then check again.'});
    const u = db.prepare('SELECT subscribed_reward FROM users WHERE id=?').get(String(req.tgUser.id));
    if (u.subscribed_reward) return res.json({ok:true,already:true});
    const tx = db.transaction(() => {
      db.prepare('UPDATE users SET subscribed_reward=1 WHERE id=?').run(String(req.tgUser.id));
      addTrava(req.tgUser.id, 5, 'Channel subscription reward');
    });
    tx();
    res.json({ok:true,amount:5});
  } catch(e) { res.status(400).json({error:'Could not verify membership. Make the bot an admin of the channel and try again.'}); }
});
app.post('/api/daily', auth, (req,res) => {
  const today = new Date().toISOString().slice(0,10);
  const u = db.prepare('SELECT daily_claim FROM users WHERE id=?').get(String(req.tgUser.id));
  if (u.daily_claim === today) return res.status(409).json({error:'Daily reward already claimed.'});
  // Fixed, free reward rotation: no paid random draw.
  const options = [1,3,5];
  const amount = options[Math.floor(Math.random()*options.length)];
  db.prepare('UPDATE users SET daily_claim=? WHERE id=?').run(today, String(req.tgUser.id));
  addTrava(req.tgUser.id, amount, 'Daily free reward');
  res.json({ok:true,amount});
});
app.post('/api/upgrade', auth, (req,res) => {
  const chance = Number(req.body.chance);
  if (!Number.isInteger(chance) || chance < 5 || chance > 100 || chance % 5 !== 0)
    return res.status(400).json({error:'Choose a chance from 5% to 100% in steps of 5.'});
  // Free demo upgrade. No TRAVA is charged; the result is transparently simulated.
  const success = crypto.randomInt(1,101) <= chance;
  const reward = success ? (chance <= 20 ? 'Telegram-style collectible: Bear' :
    chance <= 50 ? 'Telegram-style collectible: Heart' : 'Common collectible') : 'No upgrade';
  db.prepare('INSERT INTO upgrades(user_id,chance,success,reward) VALUES(?,?,?,?)')
    .run(String(req.tgUser.id), chance, success ? 1 : 0, reward);
  res.json({ok:true,success,reward,chance});
});
app.post('/api/admin/add', auth, (req,res) => {
  if (!isAdmin(req.tgUser.id)) return res.status(403).json({error:'Admin only.'});
  const userId = String(req.body.userId || '').trim();
  const amount = Number(req.body.amount);
  if (!/^\d+$/.test(userId) || !Number.isInteger(amount) || amount < 1 || amount > 100000)
    return res.status(400).json({error:'Enter a numeric Telegram user ID and amount from 1 to 100000.'});
  const exists = db.prepare('SELECT id FROM users WHERE id=?').get(userId);
  if (!exists) return res.status(404).json({error:'User has not opened the app yet.'});
  addTrava(userId, amount, 'Admin credit');
  res.json({ok:true});
});
app.get('/api/history', auth, (req,res) => {
  res.json(db.prepare('SELECT amount,reason,created_at FROM ledger WHERE user_id=? ORDER BY id DESC LIMIT 20')
    .all(String(req.tgUser.id)));
});

if (bot) {
  bot.start(ctx => {
    const url = APP_URL || 'https://your-domain.example';
    ctx.reply('Добро пожаловать в TRAVA UPGRADE 🌿', Markup.inlineKeyboard([
      Markup.button.webApp('Открыть приложение', url)
    ]));
  });
  bot.launch().catch(console.error);
}
app.listen(Number(process.env.PORT || 3000), () => console.log('TRAVA server started'));
process.once('SIGINT', () => bot && bot.stop('SIGINT'));
process.once('SIGTERM', () => bot && bot.stop('SIGTERM'));
