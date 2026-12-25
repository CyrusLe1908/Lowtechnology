require('dotenv').config();
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const cookieParser = require('cookie-parser');
const Database = require('better-sqlite3');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const SESSION_SECRET = process.env.SESSION_SECRET || 'dev-secret-change-in-prod';
const OWNER_EMAIL = (process.env.OWNER_EMAIL || '').trim().toLowerCase();

const DATA_DIR = path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(path.join(DATA_DIR, 'lowtechnology.db'));

// --- KHỞI TẠO SCHEMA & DỮ LIỆU MẪU ---
db.exec(`
  PRAGMA journal_mode = WAL;

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL,
    gender TEXT DEFAULT 'Chưa cập nhật',
    birth_date TEXT DEFAULT '',
    phone TEXT DEFAULT '',
    default_address TEXT DEFAULT '',
    avatar_url TEXT DEFAULT '',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    brand TEXT NOT NULL,
    category TEXT NOT NULL,
    spec_badge TEXT DEFAULT 'Chính hãng',
    image_url TEXT DEFAULT '',
    price INTEGER NOT NULL,
    stock INTEGER NOT NULL DEFAULT 0,
    summary TEXT DEFAULT '',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS carts (
    user_id INTEGER NOT NULL,
    device_id INTEGER NOT NULL,
    quantity INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (user_id, device_id),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_code TEXT UNIQUE NOT NULL,
    user_id INTEGER,
    customer_name TEXT NOT NULL,
    customer_phone TEXT NOT NULL,
    customer_address TEXT NOT NULL,
    delivery_type TEXT NOT NULL DEFAULT 'home',
    payment_mode TEXT NOT NULL DEFAULT 'full',
    payment_status TEXT NOT NULL DEFAULT 'pending',
    transfer_ref TEXT NOT NULL,
    subtotal_amount INTEGER NOT NULL,
    paid_amount INTEGER NOT NULL,
    remaining_amount INTEGER NOT NULL,
    items_json TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS subscribers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    confirmed INTEGER NOT NULL DEFAULT 0,
    confirm_token TEXT,
    created_at TEXT NOT NULL
  );
`);

const deviceCount = db.prepare('SELECT COUNT(*) AS c FROM devices').get().c;
if (deviceCount === 0) {
  const seed = db.prepare(`
    INSERT INTO devices (name, brand, category, spec_badge, image_url, price, stock, summary, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const now = new Date().toISOString();
  const samples = [
    ['Yamaha HS5 Studio Monitor', 'Yamaha', 'Loa', '5-inch · 70W', '', 4650000, 12, 'Loa kiểm âm phòng thu hai chiều, dải tần trung thực cho thu âm và mix nhạc.', now],
    ['JBL Charge 5', 'JBL', 'Loa', 'IP67 · 20h Pin', '', 3590000, 18, 'Loa di động chống nước bụi, âm bass mạnh mẽ, hỗ trợ sạc ngược thiết bị.', now],
    ['ThinkPad X1 Carbon Gen 11', 'Lenovo', 'Laptop', 'i7 · 16GB · 512GB', '', 34900000, 7, 'Laptop mỏng nhẹ khung carbon bền bỉ, bàn phím gõ êm cho lập trình và văn phòng.', now],
    ['iPhone 16 Pro 256GB', 'Apple', 'Điện thoại', 'Titan · 256GB', '', 28490000, 10, 'Hiệu năng ổn định, camera quay chụp chi tiết, màn hình ProMotion mượt mà.', now],
    ['Dell UltraSharp U2724DE', 'Dell', 'Màn hình', '27" QHD · 120Hz', '', 11200000, 9, 'Màn hình độ phân giải 2K chuẩn màu rộng, tích hợp hub Thunderbolt/USB-C.', now],
    ['Sony Alpha A7 IV Body', 'Sony', 'Máy ảnh', 'Full-Frame · 33MP', '', 54900000, 4, 'Máy ảnh mirrorless đa dụng quay 4K 60p và chụp ảnh độ chi tiết cao.', now]
  ];
  const tx = db.transaction(() => samples.forEach((row) => seed.run(...row)));
  tx();
}

// --- HELPERS ---
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  const parts = String(stored || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function signToken(token) {
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(token).digest('hex');
  return `${token}.${sig}`;
}

function verifySignedToken(signed) {
  if (!signed || typeof signed !== 'string') return null;
  const idx = signed.lastIndexOf('.');
  if (idx <= 0) return null;
  const token = signed.slice(0, idx);
  const sig = signed.slice(idx + 1);
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(token).digest('hex');
  const a = Buffer.from(sig, 'hex');
  const b = Buffer.from(expected, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  return token;
}

function getAuthUser(req) {
  const token = verifySignedToken(req.cookies?.lt_session);
  if (!token) return null;
  const row = db.prepare(`
    SELECT u.id, u.email, u.display_name, u.gender, u.birth_date, u.phone, u.default_address, u.avatar_url, s.expires_at
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token = ?
  `).get(token);

  if (!row) return null;
  if (Date.now() > row.expires_at) {
    db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    return null;
  }

  const isOwner = Boolean(OWNER_EMAIL && row.email.toLowerCase() === OWNER_EMAIL);
  return {
    id: row.id,
    email: row.email,
    displayName: row.display_name,
    gender: row.gender,
    birthDate: row.birth_date,
    phone: row.phone,
    defaultAddress: row.default_address,
    avatarUrl: row.avatar_url,
    isOwner
  };
}

function requireAuth(req, res, next) {
  const user = getAuthUser(req);
  if (!user) return res.status(401).json({ message: 'Vui lòng đăng nhập.' });
  req.user = user;
  next();
}

function requireOwner(req, res, next) {
  const user = getAuthUser(req);
  if (!user) return res.status(401).json({ message: 'Vui lòng đăng nhập.' });
  if (!user.isOwner) return res.status(403).json({ message: 'Chỉ tài khoản Chủ cửa hàng mới có quyền này.' });
  req.user = user;
  next();
}

function mapDevice(row) {
  return {
    id: row.id,
    name: row.name,
    brand: row.brand,
    category: row.category,
    specBadge: row.spec_badge,
    imageUrl: row.image_url,
    price: Number(row.price),
    stock: Number(row.stock),
    summary: row.summary
  };
}

function mapOrder(row) {
  let items = [];
  try {
    items = JSON.parse(row.items_json || '[]');
  } catch {
    items = [];
  }
  return {
    orderCode: row.order_code,
    createdAt: row.created_at,
    customerName: row.customer_name,
    customerPhone: row.customer_phone,
    customerAddress: row.customer_address,
    deliveryType: row.delivery_type,
    paymentMode: row.payment_mode,
    paymentStatus: row.payment_status,
    transferRef: row.transfer_ref,
    subtotalAmount: Number(row.subtotal_amount),
    paidAmount: Number(row.paid_amount),
    remainingAmount: Number(row.remaining_amount),
    items
  };
}

function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

function getBaseUrl(req) {
  const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
  const host = req.headers['x-forwarded-host'] || req.get('host') || 'cyrusle.me';
  return `${proto}://${host}`;
}

app.use(cookieParser());
app.use(express.json({ limit: '10mb' }));

// --- AUTH API ---
app.get('/api/auth/me', (req, res) => {
  const user = getAuthUser(req);
  if (!user) {
    return res.json({ authenticated: false, isOwner: false });
  }
  res.json({
    authenticated: true,
    isOwner: user.isOwner,
    email: user.email,
    displayName: user.displayName,
    gender: user.gender,
    birthDate: user.birthDate,
    phone: user.phone,
    defaultAddress: user.defaultAddress,
    avatarUrl: user.avatarUrl
  });
});

app.post('/api/auth/register', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  if (!email || !email.includes('@')) {
    return res.status(400).json({ message: 'Email không hợp lệ.' });
  }
  if (password.length < 6) {
    return res.status(400).json({ message: 'Mật khẩu tối thiểu 6 ký tự.' });
  }
  const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (exists) {
    return res.status(409).json({ message: 'Email này đã được đăng ký.' });
  }

  const displayName = email.split('@')[0];
  const now = new Date().toISOString();
  const info = db.prepare(`
    INSERT INTO users (email, password_hash, display_name, created_at)
    VALUES (?, ?, ?, ?)
  `).run(email, hashPassword(password), displayName, now);

  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + 7 * 24 * 3600 * 1000;
  db.prepare('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)').run(token, info.lastInsertRowid, expiresAt);

  res.cookie('lt_session', signToken(token), {
    httpOnly: true,
    sameSite: 'lax',
    secure: IS_PROD,
    maxAge: 7 * 24 * 3600 * 1000
  });
  res.status(201).json({ message: 'Đăng ký thành công.' });
});

app.post('/api/auth/login', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const user = db.prepare('SELECT id, password_hash FROM users WHERE email = ?').get(email);
  if (!user || !verifyPassword(password, user.password_hash)) {
    return res.status(401).json({ message: 'Sai email hoặc mật khẩu.' });
  }

  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + 7 * 24 * 3600 * 1000;
  db.prepare('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)').run(token, user.id, expiresAt);

  res.cookie('lt_session', signToken(token), {
    httpOnly: true,
    sameSite: 'lax',
    secure: IS_PROD,
    maxAge: 7 * 24 * 3600 * 1000
  });
  res.json({ message: 'Đăng nhập thành công.' });
});

app.post('/api/auth/logout', (req, res) => {
  const token = verifySignedToken(req.cookies?.lt_session);
  if (token) {
    db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
  }
  res.clearCookie('lt_session', { httpOnly: true, sameSite: 'lax', secure: IS_PROD });
  res.json({ message: 'Đã đăng xuất.' });
});

// --- PROFILE API ---
app.put('/api/profile', requireAuth, (req, res) => {
  const displayName = String(req.body?.displayName || req.user.displayName).trim() || req.user.displayName;
  const gender = String(req.body?.gender || 'Chưa cập nhật').trim();
  const birthDate = String(req.body?.birthDate || '').trim();
  const phone = String(req.body?.phone || '').trim();
  const defaultAddress = String(req.body?.defaultAddress || '').trim();
  const avatarUrl = String(req.body?.avatarUrl || '').trim();

  db.prepare(`
    UPDATE users
    SET display_name = ?, gender = ?, birth_date = ?, phone = ?, default_address = ?, avatar_url = ?
    WHERE id = ?
  `).run(displayName, gender, birthDate, phone, defaultAddress, avatarUrl, req.user.id);

  res.json({
    displayName,
    gender,
    birthDate,
    phone,
    defaultAddress,
    avatarUrl
  });
});

// --- CART API ---
app.get('/api/cart', requireAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT d.id, d.name, d.brand, d.category, d.image_url, d.price, d.stock, c.quantity
    FROM carts c
    JOIN devices d ON d.id = c.device_id
    WHERE c.user_id = ?
  `).all(req.user.id);

  res.json(rows.map((r) => ({
    id: r.id,
    name: r.name,
    brand: r.brand,
    category: r.category,
    imageUrl: r.image_url,
    price: Number(r.price),
    stock: Number(r.stock),
    quantity: Number(r.quantity)
  })));
});

app.put('/api/cart', requireAuth, (req, res) => {
  const items = Array.isArray(req.body?.items) ? req.body.items : [];
  const delStmt = db.prepare('DELETE FROM carts WHERE user_id = ?');
  const insStmt = db.prepare(`
    INSERT INTO carts (user_id, device_id, quantity)
    VALUES (?, ?, ?)
    ON CONFLICT(user_id, device_id) DO UPDATE SET quantity = quantity + excluded.quantity
  `);

  const tx = db.transaction(() => {
    delStmt.run(req.user.id);
    for (const it of items) {
      const devId = Number(it?.id);
      const qty = Math.max(1, Math.min(999, Number(it?.quantity) || 1));
      const exists = db.prepare('SELECT id FROM devices WHERE id = ?').get(devId);
      if (exists) insStmt.run(req.user.id, devId, qty);
    }
  });
  tx();
  res.json({ ok: true });
});

// --- DEVICES API ---
app.get('/api/devices', (req, res) => {
  const rows = db.prepare('SELECT * FROM devices ORDER BY id ASC').all();
  res.json(rows.map(mapDevice));
});

app.get('/api/devices/:id/image', (req, res) => {
  const dev = db.prepare('SELECT image_url FROM devices WHERE id = ?').get(Number(req.params.id));
  const img = dev?.image_url || '';

  if (img.startsWith('data:')) {
    const match = img.match(/^data:(image\/[a-zA-Z0-9.+-]+);base64,(.+)$/);
    if (match) {
      const mime = match[1];
      const buf = Buffer.from(match[2], 'base64');
      res.setHeader('Content-Type', mime);
      res.setHeader('Cache-Control', 'public, max-age=86400');
      return res.send(buf);
    }
  }

  if (/^https?:\/\//i.test(img)) {
    return res.redirect(302, img);
  }

  // Fallback SVG nếu chưa có ảnh
  res.setHeader('Content-Type', 'image/svg+xml');
  res.send(`<svg xmlns="http://www.w3.org/2000/svg" width="800" height="600" viewBox="0 0 800 600">
    <rect width="800" height="600" fill="#12141a"/>
    <text x="400" y="305" fill="#7aa4ff" font-family="Arial,sans-serif" font-size="36" text-anchor="middle">LowTechnology</text>
  </svg>`);
});

app.post('/api/devices', requireOwner, (req, res) => {
  const name = String(req.body?.name || '').trim();
  const brand = String(req.body?.brand || '').trim();
  const category = String(req.body?.category || 'Loa').trim();
  const specBadge = String(req.body?.specBadge || 'Chính hãng').trim();
  const imageUrl = String(req.body?.imageUrl || '').trim();
  const price = Number(req.body?.price);
  const stock = Number(req.body?.stock);
  const summary = String(req.body?.summary || '').trim();

  if (!name || !brand || !Number.isFinite(price) || price < 1000 || !Number.isFinite(stock) || stock < 0) {
    return res.status(400).json({ message: 'Dữ liệu thiết bị không hợp lệ.' });
  }

  const info = db.prepare(`
    INSERT INTO devices (name, brand, category, spec_badge, image_url, price, stock, summary, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(name, brand, category, specBadge, imageUrl, Math.round(price), Math.round(stock), summary, new Date().toISOString());

  const created = db.prepare('SELECT * FROM devices WHERE id = ?').get(info.lastInsertRowid);
  res.status(201).json(mapDevice(created));
});

app.put('/api/devices/:id', requireOwner, (req, res) => {
  const id = Number(req.params.id);
  const existing = db.prepare('SELECT * FROM devices WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ message: 'Không tìm thấy thiết bị.' });

  const name = String(req.body?.name ?? existing.name).trim();
  const brand = String(req.body?.brand ?? existing.brand).trim();
  const category = String(req.body?.category ?? existing.category).trim();
  const specBadge = String(req.body?.specBadge ?? existing.spec_badge).trim();
  const imageUrl = String(req.body?.imageUrl ?? existing.image_url).trim();
  const price = Number(req.body?.price ?? existing.price);
  const stock = Number(req.body?.stock ?? existing.stock);
  const summary = String(req.body?.summary ?? existing.summary).trim();

  db.prepare(`
    UPDATE devices
    SET name = ?, brand = ?, category = ?, spec_badge = ?, image_url = ?, price = ?, stock = ?, summary = ?
    WHERE id = ?
  `).run(name, brand, category, specBadge, imageUrl, Math.round(price), Math.round(stock), summary, id);

  const updated = db.prepare('SELECT * FROM devices WHERE id = ?').get(id);
  res.json(mapDevice(updated));
});

app.delete('/api/devices/:id', requireOwner, (req, res) => {
  const id = Number(req.params.id);
  const info = db.prepare('DELETE FROM devices WHERE id = ?').run(id);
  if (info.changes === 0) return res.status(404).json({ message: 'Không tìm thấy thiết bị.' });
  res.json({ ok: true });
});

// --- ORDERS API ---
app.post('/api/orders', (req, res) => {
  const user = getAuthUser(req);
  const items = Array.isArray(req.body?.items) ? req.body.items : [];
  if (!items.length) {
    return res.status(400).json({ message: 'Giỏ hàng trống.' });
  }

  const customerName = String(req.body?.customerName || 'Khách vãng lai').trim();
  const customerPhone = String(req.body?.customerPhone || '').trim();
  const customerAddress = String(req.body?.customerAddress || '').trim();
  const deliveryType = req.body?.deliveryType === 'store' ? 'store' : 'home';
  const paymentMode = req.body?.paymentMode === 'deposit30' ? 'deposit30' : 'full';
  const transferRef = String(req.body?.transferRef || '').trim() || ('LT' + Date.now().toString(36).toUpperCase());

  if (!/^(0|\+84)\d{9}$/.test(customerPhone.replace(/[\s.-]/g, ''))) {
    return res.status(400).json({ message: 'Số điện thoại không hợp lệ.' });
  }
  if (deliveryType === 'home' && !customerAddress) {
    return res.status(400).json({ message: 'Vui lòng nhập địa chỉ nhận hàng.' });
  }

  let subtotal = 0;
  const normalizedItems = [];

  const createOrderTx = db.transaction(() => {
    for (const it of items) {
      const dev = db.prepare('SELECT id, name, brand, category, image_url, price, stock FROM devices WHERE id = ?').get(Number(it?.id));
      const qty = Math.max(1, Number(it?.quantity) || 1);
      if (!dev) {
        throw new Error('Có sản phẩm không tồn tại.');
      }
      if (dev.stock < qty) {
        throw new Error(`"${dev.name}" chỉ còn ${dev.stock} sản phẩm.`);
      }
      db.prepare('UPDATE devices SET stock = stock - ? WHERE id = ?').run(qty, dev.id);
      subtotal += Number(dev.price) * qty;
      normalizedItems.push({
        id: dev.id,
        name: dev.name,
        brand: dev.brand,
        category: dev.category,
        imageUrl: dev.image_url,
        price: Number(dev.price),
        quantity: qty
      });
    }

    const paidAmount = paymentMode === 'deposit30' ? Math.round(subtotal * 0.3) : subtotal;
    const remainingAmount = subtotal - paidAmount;
    const orderCode = 'ORD-' + Date.now().toString(36).toUpperCase();
    const createdAt = new Date().toISOString();

    db.prepare(`
      INSERT INTO orders (
        order_code, user_id, customer_name, customer_phone, customer_address,
        delivery_type, payment_mode, payment_status, transfer_ref,
        subtotal_amount, paid_amount, remaining_amount, items_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)
    `).run(
      orderCode,
      user ? user.id : null,
      customerName,
      customerPhone,
      customerAddress || '458, 3F Nguyễn Hữu Thọ, Tân Hưng, TP. Hồ Chí Minh',
      deliveryType,
      paymentMode,
      transferRef,
      subtotal,
      paidAmount,
      remainingAmount,
      JSON.stringify(normalizedItems),
      createdAt
    );

    if (user) {
      db.prepare('DELETE FROM carts WHERE user_id = ?').run(user.id);
    }

    return { orderCode, subtotal, paidAmount, remainingAmount };
  });

  try {
    const result = createOrderTx();
    res.status(201).json(result);
  } catch (err) {
    res.status(400).json({ message: err.message || 'Không tạo được đơn hàng.' });
  }
});

app.get('/api/orders/my', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC').all(req.user.id);
  res.json(rows.map(mapOrder));
});

app.get('/api/orders', requireOwner, (req, res) => {
  const rows = db.prepare('SELECT * FROM orders ORDER BY id DESC').all();
  res.json(rows.map(mapOrder));
});

app.patch('/api/orders/:code/payment', requireOwner, (req, res) => {
  const code = String(req.params.code || '').trim();
  const nextStatus = String(req.body?.status || '').trim();
  const allowed = ['pending', 'deposit_paid', 'paid', 'cancelled'];
  if (!allowed.includes(nextStatus)) {
    return res.status(400).json({ message: 'Trạng thái không hợp lệ.' });
  }

  const ord = db.prepare('SELECT * FROM orders WHERE order_code = ?').get(code);
  if (!ord) return res.status(404).json({ message: 'Không tìm thấy đơn hàng.' });

  const tx = db.transaction(() => {
    if (nextStatus === 'cancelled' && ord.payment_status !== 'cancelled') {
      let items = [];
      try { items = JSON.parse(ord.items_json || '[]'); } catch {}
      for (const it of items) {
        db.prepare('UPDATE devices SET stock = stock + ? WHERE id = ?').run(Number(it.quantity) || 1, Number(it.id));
      }
    }
    db.prepare('UPDATE orders SET payment_status = ? WHERE order_code = ?').run(nextStatus, code);
  });
  tx();

  res.json({ ok: true, orderCode: code, paymentStatus: nextStatus });
});

// --- NEWSLETTER API ---
app.post('/api/newsletter', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  if (!email || !email.includes('@')) {
    return res.status(400).json({ message: 'Email không hợp lệ.' });
  }
  const token = crypto.randomBytes(20).toString('hex');
  db.prepare(`
    INSERT INTO subscribers (email, confirmed, confirm_token, created_at)
    VALUES (?, 0, ?, ?)
    ON CONFLICT(email) DO UPDATE SET confirm_token = excluded.confirm_token
  `).run(email, token, new Date().toISOString());

  // Khi gắn SMTP thực tế (Nodemailer/Resend), gửi link /api/newsletter/confirm?token=... tới email khách
  res.json({ message: 'Đã ghi nhận đăng ký. Vui lòng kiểm tra email để xác nhận nhận tin từ LowTechnology.' });
});

app.get('/api/newsletter/confirm', (req, res) => {
  const token = String(req.query?.token || '').trim();
  if (!token) return res.status(400).send('Thiếu mã xác nhận.');
  const info = db.prepare('UPDATE subscribers SET confirmed = 1, confirm_token = NULL WHERE confirm_token = ?').run(token);
  if (info.changes === 0) return res.status(404).send('Link xác nhận không hợp lệ hoặc đã sử dụng.');
  res.send('Xác nhận đăng ký nhận bản tin LowTechnology thành công!');
});

// --- SSR OPEN GRAPH CHO FACEBOOK / LINK SHARING ---
function renderHtmlWithOg(req, res, ogData) {
  const htmlPath = path.join(__dirname, 'public', 'index.html');
  let html = fs.readFileSync(htmlPath, 'utf8');
  const baseUrl = getBaseUrl(req);
  const title = escapeHtml(ogData.title || 'LowTechnology — Cửa Hàng Thiết Bị Điện Tử Chính Hãng');
  const desc = escapeHtml((ogData.description || 'Cửa hàng thiết bị điện tử LowTechnology chính hãng.').slice(0, 160));
  const img = escapeHtml(ogData.image || `${baseUrl}/api/devices/1/image`);
  const url = escapeHtml(ogData.url || `${baseUrl}/`);

  html = html
    .replace(/<title id="seoPageTitle">.*?<\/title>/s, `<title id="seoPageTitle">${title}</title>`)
    .replace(/id="seoMetaDesc"[^>]*content="[^"]*"/, `id="seoMetaDesc" name="description" content="${desc}"`)
    .replace(/id="ogTitle"[^>]*content="[^"]*"/, `id="ogTitle" property="og:title" content="${title}"`)
    .replace(/id="ogDesc"[^>]*content="[^"]*"/, `id="ogDesc" property="og:description" content="${desc}"`)
    .replace(/id="ogImage"[^>]*content="[^"]*"/, `id="ogImage" property="og:image" content="${img}"`)
    .replace(/id="ogImageSecure"[^>]*content="[^"]*"/, `id="ogImageSecure" property="og:image:secure_url" content="${img}"`)
    .replace(/id="ogUrl"[^>]*content="[^"]*"/, `id="ogUrl" property="og:url" content="${url}"`)
    .replace(/id="seoCanonicalLink"[^>]*href="[^"]*"/, `id="seoCanonicalLink" rel="canonical" href="${url}"`);

  res.send(html);
}

app.get('/san-pham/:slug', (req, res) => {
  const match = String(req.params.slug || '').match(/^(\d+)/);
  const baseUrl = getBaseUrl(req);
  if (!match) return renderHtmlWithOg(req, res, { url: `${baseUrl}/san-pham/${req.params.slug}` });

  const dev = db.prepare('SELECT * FROM devices WHERE id = ?').get(Number(match[1]));
  if (!dev) return renderHtmlWithOg(req, res, { url: `${baseUrl}/san-pham/${req.params.slug}` });

  const priceText = Number(dev.price).toLocaleString('vi-VN') + ' ₫';
  renderHtmlWithOg(req, res, {
    title: `${dev.name} (${priceText}) — LowTechnology`,
    description: dev.summary || `${dev.brand} · ${dev.category} · ${dev.spec_badge} — Giá ${priceText}.`,
    image: `${baseUrl}/api/devices/${dev.id}/image`,
    url: `${baseUrl}${req.originalUrl}`
  });
});

app.get('/loai/:catSlug', (req, res) => {
  const baseUrl = getBaseUrl(req);
  const firstDev = db.prepare('SELECT id FROM devices LIMIT 1').get();
  renderHtmlWithOg(req, res, {
    title: `Danh mục ${req.params.catSlug} — LowTechnology`,
    description: 'Khám phá thiết bị điện tử chính hãng tại LowTechnology.',
    image: firstDev ? `${baseUrl}/api/devices/${firstDev.id}/image` : `${baseUrl}/api/devices/1/image`,
    url: `${baseUrl}${req.originalUrl}`
  });
});

app.use(express.static(path.join(__dirname, 'public')));

app.get('*', (req, res) => {
  renderHtmlWithOg(req, res, {
    image: `${getBaseUrl(req)}/api/devices/1/image`,
    url: `${getBaseUrl(req)}/`
  });
});

app.listen(PORT, '127.0.0.1', () => {
  console.log(`LowTechnology server running at http://127.0.0.1:${PORT}`);
});