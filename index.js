const express = require('express');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const DB_PATH = path.join(__dirname, 'db.json');

function loadDB() {
  if (!fs.existsSync(DB_PATH)) {
    const initial = { users: [], textures: [] };
    fs.writeFileSync(DB_PATH, JSON.stringify(initial, null, 2));
    return initial;
  }
  try {
    return JSON.parse(fs.readFileSync(DB_PATH, 'utf-8'));
  } catch (e) {
    return { users: [], textures: [] };
  }
}

function saveDB(db) {
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}

let db = loadDB();

// Главная страница -> регистрация
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'register.html'));
});

app.get('/api/stats', (req, res) => {
  res.json({ users: db.users.length, server: 'StLauncher Auth' });
});

app.post('/api/register', (req, res) => {
  const { username, email, password } = req.body || {};
  if (!username || !email || !password) {
    return res.status(400).json({ error: 'Заполните все поля' });
  }
  if (!/^[a-zA-Z0-9_]{3,16}$/.test(username)) {
    return res.status(400).json({ error: 'Ник: 3-16 символов (A-Z, 0-9, _)' });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: 'Пароль минимум 6 символов' });
  }

  db = loadDB();
  const exists = db.users.find(
    u => u.username.toLowerCase() === username.toLowerCase() || u.email.toLowerCase() === email.toLowerCase()
  );
  if (exists) {
    return res.status(409).json({ error: 'Ник или Email уже заняты' });
  }

  const newUser = {
    id: db.users.length + 1,
    username,
    email,
    password_hash: bcrypt.hashSync(password, 10),
    uuid: uuidv4().replace(/-/g, ''),
    access_token: null,
    client_token: null,
    created_at: new Date().toISOString()
  };

  db.users.push(newUser);
  db.textures.push({ uuid: newUser.uuid, skin_url: '', cape_url: '' });
  saveDB(db);

  res.json({ ok: true, uuid: newUser.uuid, username: newUser.username });
});

// ===== YGGDRASIL =====
const ygg = express.Router();
ygg.use(express.json());

app.get('/api/yggdrasil', (req, res) => {
  const host = req.protocol + '://' + req.get('host');
  res.json({
    meta: {
      serverName: 'StLauncher Auth',
      implementationName: 'StYggdrasil',
      implementationVersion: '1.0.0',
      links: { homepage: host, register: `${host}/` }
    },
    skinDomains: [req.hostname],
    signaturePublickey: ''
  });
});

ygg.post('/authserver/authenticate', (req, res) => {
  const { username, password, clientToken } = req.body || {};
  db = loadDB();
  const user = db.users.find(u => u.username.toLowerCase() === (username || '').toLowerCase());
  if (!user || !bcrypt.compareSync(password || '', user.password_hash)) {
    return res.status(403).json({
      error: 'ForbiddenOperationException',
      errorMessage: 'Неверный логин или пароль'
    });
  }

  const accessToken = crypto.randomBytes(32).toString('hex');
  user.access_token = accessToken;
  user.client_token = clientToken || uuidv4();
  saveDB(db);

  res.json({
    accessToken,
    clientToken: user.client_token,
    availableProfiles: [{ id: user.uuid, name: user.username }],
    selectedProfile: { id: user.uuid, name: user.username }
  });
});

ygg.post('/authserver/refresh', (req, res) => {
  const { accessToken, clientToken } = req.body || {};
  db = loadDB();
  const user = db.users.find(u => u.access_token === accessToken);
  if (!user) {
    return res.status(403).json({ error: 'ForbiddenOperationException', errorMessage: 'Invalid token' });
  }
  const newToken = crypto.randomBytes(32).toString('hex');
  user.access_token = newToken;
  saveDB(db);
  res.json({
    accessToken: newToken,
    clientToken: clientToken || user.client_token,
    selectedProfile: { id: user.uuid, name: user.username }
  });
});

ygg.post('/authserver/validate', (req, res) => {
  const { accessToken } = req.body || {};
  db = loadDB();
  const user = db.users.find(u => u.access_token === accessToken);
  res.sendStatus(user ? 204 : 403);
});

ygg.post('/authserver/invalidate', (req, res) => {
  const { accessToken } = req.body || {};
  db = loadDB();
  const user = db.users.find(u => u.access_token === accessToken);
  if (user) {
    user.access_token = null;
    saveDB(db);
  }
  res.sendStatus(204);
});

ygg.get('/sessionserver/session/minecraft/profile/:uuid', (req, res) => {
  db = loadDB();
  const user = db.users.find(u => u.uuid === req.params.uuid);
  if (!user) return res.status(404).json({ error: 'Profile not found' });

  const tex = db.textures.find(t => t.uuid === user.uuid);
  const texturesObj = {};
  if (tex && tex.skin_url) texturesObj.SKIN = { url: tex.skin_url };
  if (tex && tex.cape_url) texturesObj.CAPE = { url: tex.cape_url };

  const b64 = Buffer.from(JSON.stringify({ timestamp: Date.now(), profileId: user.uuid, profileName: user.username, textures: texturesObj })).toString('base64');

  res.json({
    id: user.uuid,
    name: user.username,
    properties: [{ name: 'textures', value: b64 }]
  });
});

app.use('/api/yggdrasil', ygg);
app.use('/', ygg);

const PORT = process.env.APP_PORT || process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => console.log(`StLauncher Auth Server running on port ${PORT}`));
