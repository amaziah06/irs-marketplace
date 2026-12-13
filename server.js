const express = require('express'), Database = require('better-sqlite3'), bcrypt = require('bcryptjs');
const crypto = require('crypto'), path = require('path'), fs = require('fs'), multer = require('multer');
const cookieSession = require('cookie-session'), rateLimit = require('express-rate-limit');

const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const UP = path.join(DATA, 'uploads');
fs.mkdirSync(UP, { recursive: true });
const db = new Database(path.join(DATA, 'irs.db'));
db.pragma('journal_mode = WAL'); db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, pass TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'buyer', name TEXT, verified INTEGER DEFAULT 0, active INTEGER DEFAULT 1, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY, kind TEXT, ref_id INTEGER, expires INTEGER, used INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS counters(k TEXT PRIMARY KEY, n INTEGER);
INSERT OR IGNORE INTO counters VALUES('vendor',0);
CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY, name TEXT NOT NULL, icon TEXT, parent_id INTEGER REFERENCES categories(id), active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS vendors(id INTEGER PRIMARY KEY, user_id INTEGER UNIQUE REFERENCES users(id), vendor_code TEXT UNIQUE, full_name TEXT, business_name TEXT, email TEXT, phone TEXT, department TEXT, level TEXT, category_id INTEGER REFERENCES categories(id), description TEXT, location TEXT, logo TEXT, verification TEXT, status TEXT DEFAULT 'pending', reason TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS listings(id INTEGER PRIMARY KEY, vendor_id INTEGER NOT NULL REFERENCES vendors(id), title TEXT, description TEXT, category_id INTEGER REFERENCES categories(id), kind TEXT DEFAULT 'product', price INTEGER, stock INTEGER, details TEXT, image TEXT, status TEXT DEFAULT 'active', featured INTEGER DEFAULT 0, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS cart_items(user_id INTEGER, listing_id INTEGER, qty INTEGER, PRIMARY KEY(user_id, listing_id));
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, ref TEXT UNIQUE, buyer_id INTEGER NOT NULL REFERENCES users(id), total INTEGER, payment_status TEXT DEFAULT 'awaiting_payment', payment_ref TEXT, phone TEXT, address TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS order_items(id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id), vendor_id INTEGER NOT NULL, vendor_code TEXT, listing_id INTEGER, title TEXT, qty INTEGER, unit_price INTEGER, status TEXT DEFAULT 'awaiting_payment', updated TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS complaints(id INTEGER PRIMARY KEY, buyer_id INTEGER, vendor_id INTEGER, listing_id INTEGER, order_ref TEXT, reason TEXT, description TEXT, status TEXT DEFAULT 'open', notes TEXT DEFAULT '', created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS audit_logs(id INTEGER PRIMARY KEY, actor TEXT, action TEXT, detail TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_logs BEGIN SELECT RAISE(ABORT,'audit logs are immutable'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_logs BEGIN SELECT RAISE(ABORT,'audit logs are immutable'); END;
CREATE TRIGGER IF NOT EXISTS oi_no_delete BEFORE DELETE ON order_items BEGIN SELECT RAISE(ABORT,'order records cannot be deleted'); END;
CREATE TRIGGER IF NOT EXISTS ord_no_delete BEFORE DELETE ON orders BEGIN SELECT RAISE(ABORT,'order records cannot be deleted'); END;
`);
db.exec(`
CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY, user_id INTEGER, text TEXT, link TEXT, seen INTEGER DEFAULT 0, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS threads(id INTEGER PRIMARY KEY, buyer_id INTEGER NOT NULL, vendor_id INTEGER NOT NULL, listing_id INTEGER, created TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(buyer_id,vendor_id));
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, thread_id INTEGER NOT NULL REFERENCES threads(id), sender_id INTEGER NOT NULL, body TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP);
`);
db.exec(`
CREATE TABLE IF NOT EXISTS listing_images(id INTEGER PRIMARY KEY, listing_id INTEGER NOT NULL REFERENCES listings(id), file TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY, listing_id INTEGER NOT NULL, vendor_id INTEGER NOT NULL, buyer_id INTEGER NOT NULL, rating INTEGER NOT NULL, comment TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(buyer_id,listing_id));
`);
try { db.exec('ALTER TABLE users ADD COLUMN last_seen INTEGER'); } catch (e) { /* column already exists */ }
if (!db.prepare('SELECT COUNT(*) c FROM categories').get().c) {
  const ins = db.prepare('INSERT INTO categories(name,icon) VALUES(?,?)');
  [['Fashion & Clothing', '👕'], ['Shoes, Bags & Accessories', '👟'], ['Beauty & Personal Care', '💄'], ['Food & Groceries', '🍽️'], ['Electronics & Technology', '💻'], ['Books, Education & Stationery', '📚'], ['Home, Furniture & Lifestyle', '🛋️'], ['Health, Fitness & Wellness', '🏋️'], ['Transport & Logistics', '🚚'], ['Professional & Digital Services', '🧑‍💻'], ['Events & Entertainment', '🎉'], ['Repairs & Skilled Trades', '🔧'], ['Agriculture & Pets', '🌱'], ['Real Estate & Accommodation', '🏠'], ['Automotive', '🚗'], ['Other / Not listed', '⋯']].forEach(c => ins.run(...c));
}

const notify = (uid, text, link) => { if (uid) db.prepare('INSERT INTO notifications(user_id,text,link) VALUES(?,?,?)').run(uid, text, link); };
const vuid = vid => db.prepare('SELECT user_id FROM vendors WHERE id=?').get(vid)?.user_id;
const audit = (actor, action, detail) => db.prepare('INSERT INTO audit_logs(actor,action,detail) VALUES(?,?,?)').run(actor, action, detail);
// Secure first-admin bootstrap from environment variables only (no public admin sign-up).
if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD && !db.prepare("SELECT 1 FROM users WHERE role='admin'").get()) {
  db.prepare("INSERT INTO users(email,pass,role,name,verified) VALUES(?,?, 'admin','Administrator',1)").run(process.env.ADMIN_EMAIL.toLowerCase(), bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12));
  audit('system', 'admin_bootstrap', process.env.ADMIN_EMAIL);
}

let mailer = null;
if (process.env.SMTP_HOST) { try { mailer = require('nodemailer').createTransport({ host: process.env.SMTP_HOST, port: +process.env.SMTP_PORT || 587, auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } }); } catch (e) { console.error(e); } }
async function mail(to, subject, text) {
  if (!mailer) { console.log('[email not configured]', to, subject, text); return false; }
  try { await mailer.sendMail({ from: process.env.MAIL_FROM, to, subject, text }); return true; } catch (e) { console.error(e); return false; }
}
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
function makeToken(kind, ref, hours) {
  const t = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO tokens(hash,kind,ref_id,expires) VALUES(?,?,?,?)').run(sha(t), kind, ref, Date.now() + hours * 3600e3);
  return t;
}
const useToken = (t, kind) => db.prepare('SELECT * FROM tokens WHERE hash=? AND kind=? AND used=0 AND expires>?').get(sha(t), kind, Date.now());

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const naira = n => '₦' + Number(n || 0).toLocaleString('en-NG');
const base = req => process.env.BASE_URL || req.protocol + '://' + req.get('host');
const safeNext = n => (typeof n === 'string' && n.startsWith('/') && !n.startsWith('//')) ? n : '';

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => { res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin' }); next(); });
app.use('/uploads', express.static(UP, { maxAge: '7d' }));
const A = require('./assets'); // CSS and images are bundled in assets.js so no public folder is needed
const asset = (url, type, body) => app.get(url, (q, r) => r.set({ 'Content-Type': type, 'Cache-Control': 'public, max-age=86400' }).send(body));
asset('/style.css', 'text/css; charset=utf-8', A.css); asset('/logo.png', 'image/png', A.logo); asset('/favicon.png', 'image/png', A.fav);
asset('/hero-people.jpg', 'image/jpeg', A.people); asset('/hero-building.jpg', 'image/jpeg', A.building);
app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h' }));
app.use(express.urlencoded({ extended: false, limit: '100kb' }));
app.use(cookieSession({ name: 'irs', keys: [process.env.SESSION_SECRET || 'dev-only-change-me'], maxAge: 7 * 864e5, httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' }));
app.get('/health', (q, r) => r.send('ok'));

app.use((req, res, next) => {
  req.session.csrf ||= crypto.randomBytes(16).toString('hex');
  req.user = req.session.uid ? db.prepare('SELECT * FROM users WHERE id=? AND active=1').get(req.session.uid) : null;
  if (req.user && Date.now() - (req.user.last_seen || 0) > 20000) db.prepare('UPDATE users SET last_seen=? WHERE id=?').run(Date.now(), req.user.id);
  req.vendor = req.user?.role === 'vendor' ? db.prepare('SELECT * FROM vendors WHERE user_id=?').get(req.user.id) : null;
  if (req.method === 'POST' && (req.body?._csrf || req.query._csrf) !== req.session.csrf) return res.status(403).send('Session expired. Go back, refresh the page and try again.');
  next();
});
const limiter = rateLimit({ windowMs: 15 * 60e3, max: 30, standardHeaders: true, legacyHeaders: false });
const upload = multer({
  storage: multer.diskStorage({ destination: UP, filename: (q, f, cb) => cb(null, crypto.randomBytes(12).toString('hex') + ({ 'image/jpeg': '.jpg', 'image/png': '.png', 'image/webp': '.webp' }[f.mimetype] || '.bin')) }),
  limits: { fileSize: 3 * 1024 * 1024 }, fileFilter: (q, f, cb) => cb(null, ['image/jpeg', 'image/png', 'image/webp'].includes(f.mimetype))
});
const need = (...roles) => (req, res, next) => {
  if (!req.user) return res.redirect('/login?next=' + encodeURIComponent(req.originalUrl));
  if (!roles.includes(req.user.role)) return res.status(403).send(page(req, 'Not allowed', '<main class="wrap"><h1>Not allowed</h1><p>Your account type cannot open this page.</p></main>'));
  next();
};
const needVendor = [need('vendor'), (req, res, next) => (req.vendor && req.vendor.status === 'approved') ? next() : res.status(403).send(page(req, 'Account suspended', '<main class="wrap"><h1>Vendor account not active</h1><p>Contact the administrator.</p></main>'))];
const flash = (req, m) => { req.session.flash = m; };
const csrf = req => `<input type="hidden" name="_csrf" value="${req.session.csrf}">`;
const publicV = "v.status='approved' AND v.user_id IS NOT NULL";

function page(req, title, body) {
  const cartN = req.user?.role === 'buyer' ? db.prepare('SELECT COALESCE(SUM(qty),0) n FROM cart_items WHERE user_id=?').get(req.user.id).n : 0;
  const f = req.session.flash; req.session.flash = null;
  const cats = db.prepare('SELECT name FROM categories WHERE active=1').all();
  const u = req.user;
  const nN = u ? db.prepare('SELECT COUNT(*) n FROM notifications WHERE user_id=? AND seen=0').get(u.id).n : 0;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} | IRS Marketplace</title><meta name="description" content="IRS Marketplace - Shop. Sell. Connect. The campus marketplace of the International Relations Department, ESUT.">
<link rel="icon" href="/favicon.png"><link rel="stylesheet" href="/style.css?v=${A.v}"></head><body>
<div class="topbar"><span>Enugu State University of Science and Technology (ESUT) | International Relations Department</span><span><a href="/about">About</a> <a href="/contact">Contact Us</a></span></div>
<header class="nav"><a class="brand" href="/"><img src="/logo.png" alt="IRS Marketplace logo" width="62" height="44"><b>IRS <span>Marketplace</span><small>Shop. Sell. Connect.</small></b></a>
<form class="search" action="/search" role="search"><input name="q" list="sg" placeholder="Search businesses, products, services…" aria-label="Search" autocomplete="off"><datalist id="sg">${cats.map(c => `<option value="${esc(c.name)}">`).join('')}</datalist><button aria-label="Search">🔍</button></form>
<nav><a href="/">Home</a><a href="/shop">Shop</a><a href="/businesses">Businesses</a><a href="/categories">Categories</a>
${u && u.role !== 'admin' ? `<a href="/messages">✉ Messages</a><a href="/notifications">🔔${nN ? `<i class="bdg">${nN}</i>` : ''}</a>` : ''}
${!u ? '<a class="btn blue sm" href="/login">Buyer Login</a><a class="btn gold sm" href="/login?as=vendor">Vendor Login</a>' :
      `<a class="btn blue sm" href="${u.role === 'admin' ? '/admin' : u.role === 'vendor' ? '/vendor' : '/orders'}">${u.role === 'buyer' ? 'My Orders' : 'Dashboard'}</a><form method="post" action="/logout" class="inline">${csrf(req)}<button class="btn line sm">Log out</button></form>`}
${u?.role !== 'vendor' && u?.role !== 'admin' ? `<a class="cart" href="/cart" aria-label="Cart">🛒<i>${cartN}</i></a>` : ''}</nav></header>
${f ? `<div class="flash" role="status">${esc(f)}</div>` : ''}${body}
<footer><div class="wrap fgrid"><div><b>IRS Marketplace</b><p>Shop. Sell. Connect.<br>International Relations Department, ESUT.</p></div>
<div><a href="/shop">Shop</a><a href="/businesses">Businesses</a><a href="/vendor/apply">Become a vendor</a></div><div><a href="/policy">Prohibited items &amp; policy</a><a href="/about">About</a><a href="/contact">Contact &amp; reporting</a></div></div><p class="copy">© ${new Date().getFullYear()} IRS Marketplace. The platform helps investigate complaints but cannot guarantee fraud prevention.</p></footer></body></html>`;
}
const img = (src, alt, fallback) => src ? `<img src="/uploads/${esc(src)}" alt="${esc(alt)}" loading="lazy">` : `<div class="ph">${fallback || '🛍️'}</div>`;
const lcard = l => `<a class="card" href="/listing/${l.id}">${img(l.image, l.title)}<div class="cb"><h3>${esc(l.title)}</h3><p class="price">${l.price ? naira(l.price) : 'Contact for price'}</p><p class="mut">${esc(l.business_name)}${l.kind === 'service' ? ' · Service' : ''}${l.rcount ? ' · ★ ' + l.rating : ''}</p></div></a>`;
const vcard = v => `<a class="card vc" href="/business/${v.id}">${img(v.logo, v.business_name, '🏪')}<div class="cb"><h3>${esc(v.business_name)} <em class="tick" title="Approved by administrator">✔</em></h3><p class="mut">${esc(v.cname || '')}${v.location ? ' · ' + esc(v.location) : ''}${v.rcount ? ' · ★ ' + v.rating + ' (' + v.rcount + ')' : ''}</p><p>${esc((v.description || '').slice(0, 90))}</p><span class="btn blue sm">View Business</span></div></a>`;
const LSEL = `SELECT l.*,v.business_name,v.vendor_code,c.name cname,(SELECT ROUND(AVG(rating),1) FROM reviews WHERE vendor_id=v.id) rating,(SELECT COUNT(*) FROM reviews WHERE vendor_id=v.id) rcount FROM listings l JOIN vendors v ON v.id=l.vendor_id LEFT JOIN categories c ON c.id=l.category_id WHERE l.status='active' AND ${publicV}`;
const VSEL = `SELECT v.*,c.name cname,(SELECT ROUND(AVG(rating),1) FROM reviews WHERE vendor_id=v.id) rating,(SELECT COUNT(*) FROM reviews WHERE vendor_id=v.id) rcount FROM vendors v LEFT JOIN categories c ON c.id=v.category_id WHERE ${publicV}`;

const gallery = l => {
  const ims = db.prepare('SELECT file FROM listing_images WHERE listing_id=? ORDER BY id').all(l.id).map(r => r.file);
  if (!ims.length && l.image) ims.push(l.image);
  if (!ims.length) return img(null, l.title);
  return `<img src="/uploads/${esc(ims[0])}" alt="${esc(l.title)}" id="mainimg">${ims.length > 1 ? `<div class="thumbs">${ims.map(f => `<img src="/uploads/${esc(f)}" alt="Photo of ${esc(l.title)}" tabindex="0" onclick="document.getElementById('mainimg').src=this.src">`).join('')}</div>` : ''}`;
};
const reviewsBlock = (req, l) => {
  const rs = db.prepare('SELECT r.*,u.name FROM reviews r JOIN users u ON u.id=r.buyer_id WHERE r.listing_id=? ORDER BY r.id DESC LIMIT 50').all(l.id);
  const avg = rs.length ? (rs.reduce((t, r) => t + r.rating, 0) / rs.length).toFixed(1) : null;
  const can = req.user?.role === 'buyer' && db.prepare("SELECT 1 FROM order_items i JOIN orders o ON o.id=i.order_id WHERE o.buyer_id=? AND i.listing_id=? AND i.status='completed'").get(req.user.id, l.id) && !db.prepare('SELECT 1 FROM reviews WHERE buyer_id=? AND listing_id=?').get(req.user.id, l.id);
  return `<section class="wrap"><h2>Reviews ${avg ? `<span class="price">★ ${avg} (${rs.length})</span>` : ''}</h2>
${can ? `<form method="post" action="/listing/${l.id}/review" class="form box">${csrf(req)}<b>You bought this. How was it?</b><label>Rating<select name="rating">${[5, 4, 3, 2, 1].map(n => `<option value="${n}">${'★'.repeat(n)} (${n})</option>`).join('')}</select></label><label>Comment<textarea name="comment" rows="3" maxlength="600"></textarea></label><button class="btn blue">Post review</button></form>` : ''}
${rs.map(r => `<div class="box"><b>${'★'.repeat(r.rating)}${'☆'.repeat(5 - r.rating)}</b> <span class="mut">${esc(r.name || 'Buyer')} · ${r.created.slice(0, 10)}</span><p>${esc(r.comment)}</p>${req.user?.role === 'admin' ? `<form method="post" action="/admin/reviews/${r.id}/delete">${csrf(req)}<button class="btn line sm">Remove review</button></form>` : ''}</div>`).join('') || '<p class="empty">No reviews yet. Buyers can review after their order is completed.</p>'}</section>`;
};
const days14 = () => Array.from({ length: 14 }, (_, k) => new Date(Date.now() - (13 - k) * 864e5).toISOString().slice(0, 10));
const short = n => n >= 1e6 ? (n / 1e6).toFixed(1) + 'M' : n >= 1e3 ? (n / 1e3).toFixed(1) + 'k' : String(n);
const series = (sql, params = []) => { const m = Object.fromEntries(db.prepare(sql).all(...params).map(r => [r.d, r.n])); return days14().map(d => [d.slice(5), m[d] || 0]); };
const PAID = "('payment_confirmed','processing','dispatched','completed')";
const salesSeries = (where = '1=1', params = []) => series(`SELECT substr(o.created,1,10) d, SUM(i.qty*i.unit_price) n FROM order_items i JOIN orders o ON o.id=i.order_id WHERE i.status IN ${PAID} AND ${where} AND o.created>=date('now','-13 day') GROUP BY d`, params);
const bars = (data, fmt = String) => { const max = Math.max(1, ...data.map(d => d[1])); return `<div class="bars" role="img" aria-label="Bar chart">${data.map(d => `<div class="bar" title="${esc(d[0])}: ${fmt(d[1])}"><b>${d[1] ? fmt(d[1]) : ''}</b><div class="col"><i style="height:${Math.round(d[1] / max * 100)}%"></i></div><span>${esc(d[0])}</span></div>`).join('')}</div>`; };
const hbars = (rows, fmt = String) => { const max = Math.max(1, ...rows.map(r => r[1])); return rows.map(r => `<div class="hb"><span>${esc(r[0])}</span><div><i style="width:${Math.round(r[1] / max * 100)}%"></i></div><b>${fmt(r[1])}</b></div>`).join('') || '<p class="empty">No data yet.</p>'; };
const saveImgs = (lid, files, max) => {
  const l = db.prepare('SELECT image FROM listings WHERE id=?').get(lid);
  let have = db.prepare('SELECT COUNT(*) n FROM listing_images WHERE listing_id=?').get(lid).n;
  if (!have && l.image && !(files || []).some(f => f.filename === l.image)) { db.prepare('INSERT INTO listing_images(listing_id,file) VALUES(?,?)').run(lid, l.image); have = 1; }
  (files || []).slice(0, Math.max(0, max - have)).forEach(f => db.prepare('INSERT INTO listing_images(listing_id,file) VALUES(?,?)').run(lid, f.filename));
};
const imgManager = (req, l) => { const ims = db.prepare('SELECT * FROM listing_images WHERE listing_id=? ORDER BY id').all(l.id); return ims.length ? `<h2>Current photos</h2><div class="thumbs">${ims.map(i => `<form method="post" action="/vendor/listings/${l.id}/images/${i.id}" class="imgx"><img src="/uploads/${esc(i.file)}" alt="">${csrf(req)}<button class="btn line sm">Delete</button></form>`).join('')}</div>` : ''; };

// ---------- Public pages ----------
app.get('/', (req, res) => {
  const cats = db.prepare('SELECT * FROM categories WHERE active=1 AND parent_id IS NULL LIMIT 8').all();
  const feat = db.prepare(LSEL + ' ORDER BY l.featured DESC, l.id DESC LIMIT 8').all();
  const vs = db.prepare(VSEL + ' ORDER BY v.id DESC LIMIT 4').all();
  res.send(page(req, 'Shop. Sell. Connect.', `
<section class="hero"><div class="hbg"></div><div class="wrap hg"><div class="htext"><h1>IRS <span>Marketplace</span></h1><p class="lead">Your One-Stop Shop for Quality Products and Services.</p><p>Discover great deals, support fellow students, and grow your business with us.</p>
<form class="hsearch" action="/search"><input name="q" placeholder="Try “makeup artist”, “phone repair”, “cakes”…" aria-label="Search"><button class="btn gold">Search</button></form>
<p class="cta"><a class="btn gold" href="/shop">🛒 Start Shopping →</a> <a class="btn ghost" href="/vendor/apply">🏪 Become a Vendor</a></p></div>
<div class="hright"><img src="/hero-people.jpg" alt="Two students shopping on a phone"></div></div>
<div class="badges"><span><i>🛡️</i>Safe &amp; Traceable Orders</span><span><i>🤝</i>Verified Vendors</span><span><i>⚡</i>Fast &amp; Easy Shopping</span></div></section>
<section class="wrap tray"><h2 class="chip">▦ Popular Categories</h2><div class="cats">${cats.map(c => `<a href="/search?cat=${c.id}"><span>${c.icon || '🛍️'}</span>${esc(c.name)}</a>`).join('')}</div><p><a href="/categories">View all categories →</a></p></section>
<section class="wrap split"><div class="panel"><h2 class="chip">⭐ Featured Products</h2>${feat.length ? `<div class="grid">${feat.map(lcard).join('')}</div>` : '<p class="empty">🛍️ No listings yet.<br>Approved vendors will appear here.</p>'}</div>
<div class="panel"><h2 class="chip">🏆 Top Vendors</h2>${vs.length ? `<div class="grid">${vs.map(vcard).join('')}</div>` : '<p class="empty">🏪 No approved businesses yet.<br><a href="/vendor/apply">Apply to be the first.</a></p>'}</div></section>
<section class="band"><div class="wrap two"><div><h2>How it works</h2><h3>Buyers</h3><p>Create an account with your email, search for what you need, add to cart and place your order.</p><h3>Vendors</h3><p>Apply, get approved, receive your Vendor ID and activation link, then list your products or services.</p></div>
<div><h2>Trust &amp; safety</h2><p>Every vendor is reviewed by the administrator. Every order item is traced to its vendor. See something suspicious? Use <b>Report</b> on any listing or business page. Never pay into personal accounts outside the platform.</p></div></div></section>`));
});
app.get('/categories', (req, res) => {
  const cats = db.prepare('SELECT * FROM categories WHERE active=1 AND parent_id IS NULL').all();
  res.send(page(req, 'Categories', `<main class="wrap"><h1>Categories</h1>${cats.map(c => `<h3><a href="/search?cat=${c.id}">${c.icon || ''} ${esc(c.name)}</a></h3><p>${db.prepare('SELECT * FROM categories WHERE parent_id=? AND active=1').all(c.id).map(s => `<a class="tag" href="/search?cat=${s.id}">${esc(s.name)}</a>`).join('') || '<span class="mut">No subcategories yet</span>'}</p>`).join('')}</main>`));
});
function searchData(q, cat, min, max, sort, type, rating) {
  const terms = (q || '').split(/\s+/).filter(Boolean).slice(0, 6);
  const mk = cols => terms.map(() => '(' + cols.map(c => c + ' LIKE ?').join(' OR ') + ')').join(' AND ');
  const pr = cols => terms.flatMap(t => cols.map(() => '%' + t + '%'));
  const lc = ['l.title', 'l.description', 'l.details', 'v.business_name', 'v.full_name', 'c.name'], vc = ['v.business_name', 'v.full_name', 'v.description', 'v.location', 'c.name'];
  let ls = LSEL, lp = [], vs = VSEL, vp = [];
  if (terms.length) { ls += ' AND ' + mk(lc); lp.push(...pr(lc)); vs += ' AND ' + mk(vc); vp.push(...pr(vc)); }
  if (+cat) { ls += ' AND (l.category_id=? OR l.category_id IN (SELECT id FROM categories WHERE parent_id=?))'; lp.push(+cat, +cat); vs += ' AND (v.category_id=? OR v.category_id IN (SELECT id FROM categories WHERE parent_id=?))'; vp.push(+cat, +cat); }
  if (+min) { ls += ' AND l.price>=?'; lp.push(+min); } if (+max) { ls += ' AND l.price<=?'; lp.push(+max); }
  if (type === 'product' || type === 'service') { ls += ' AND l.kind=?'; lp.push(type); }
  if (+rating) { const f = ' AND (SELECT AVG(rating) FROM reviews WHERE vendor_id=v.id)>=?'; ls += f; lp.push(+rating); vs += f; vp.push(+rating); }
  ls += { rating: ' ORDER BY rating DESC', price_asc: ' ORDER BY l.price ASC', price_desc: ' ORDER BY l.price DESC' }[sort] || ' ORDER BY l.id DESC';
  return { listings: db.prepare(ls + ' LIMIT 60').all(...lp), vendors: db.prepare(vs + (sort === 'rating' ? ' ORDER BY rating DESC' : ' ORDER BY v.id DESC') + ' LIMIT 30').all(...vp) };
}
function filterForm(a, cats, vendorsToo) {
  return `<form class="filters" action="${a.action}"><input name="q" value="${esc(a.q)}" placeholder="Search"><select name="cat"><option value="">All categories</option>${cats.map(c => `<option value="${c.id}" ${+a.cat === c.id ? 'selected' : ''}>${c.parent_id ? '— ' : ''}${esc(c.name)}</option>`).join('')}</select><input name="min" type="number" min="0" value="${esc(a.min)}" placeholder="Min ₦"><input name="max" type="number" min="0" value="${esc(a.max)}" placeholder="Max ₦"><select name="type"><option value="">Products &amp; services</option><option value="product" ${a.type === 'product' ? 'selected' : ''}>Products</option><option value="service" ${a.type === 'service' ? 'selected' : ''}>Services</option></select><select name="sort"><option value="">Newest</option><option value="price_asc" ${a.sort === 'price_asc' ? 'selected' : ''}>Price: low to high</option><option value="price_desc" ${a.sort === 'price_desc' ? 'selected' : ''}>Price: high to low</option><option value="rating" ${a.sort === 'rating' ? 'selected' : ''}>Top rated</option></select><select name="rating"><option value="">Any rating</option>${[4, 3, 2].map(n => `<option value="${n}" ${+a.rating === n ? 'selected' : ''}>${n}★ &amp; up</option>`).join('')}</select><button class="btn blue">Apply</button></form>`;
}
const allCats = () => db.prepare('SELECT * FROM categories WHERE active=1 ORDER BY COALESCE(parent_id,id),parent_id IS NOT NULL,name').all();
app.get('/search', (req, res) => {
  const a = { action: '/search', ...req.query }; const r = searchData(a.q, a.cat, a.min, a.max, a.sort, a.type, a.rating);
  res.send(page(req, 'Search', `<main class="wrap"><h1>${a.q ? 'Results for “' + esc(a.q) + '”' : 'Browse everything'}</h1>${filterForm(a, allCats())}
<h2>Businesses (${r.vendors.length})</h2>${r.vendors.length ? `<div class="grid">${r.vendors.map(vcard).join('')}</div>` : '<p class="empty">No matching businesses.</p>'}
<h2>Products &amp; services (${r.listings.length})</h2>${r.listings.length ? `<div class="grid">${r.listings.map(lcard).join('')}</div>` : `<p class="empty">Nothing found. Try a broader word, or <a href="/categories">browse categories</a>.</p>`}</main>`));
});
app.get('/shop', (req, res) => {
  const a = { action: '/shop', ...req.query }; const r = searchData(a.q, a.cat, a.min, a.max, a.sort, a.type, a.rating);
  res.send(page(req, 'Shop', `<main class="wrap"><h1>Shop</h1>${filterForm(a, allCats())}${r.listings.length ? `<div class="grid">${r.listings.map(lcard).join('')}</div>` : '<p class="empty">No listings match yet.</p>'}</main>`));
});
app.get('/businesses', (req, res) => {
  const vs = db.prepare(VSEL + ' ORDER BY v.business_name').all();
  res.send(page(req, 'Businesses', `<main class="wrap"><h1>Businesses &amp; Vendors</h1>${vs.length ? `<div class="grid">${vs.map(vcard).join('')}</div>` : '<p class="empty">No approved businesses yet.</p>'}</main>`));
});
app.get('/business/:id', (req, res) => {
  const v = db.prepare(VSEL + ' AND v.id=?').get(+req.params.id);
  if (!v) return res.status(404).send(page(req, 'Not found', '<main class="wrap"><h1>Business not found</h1></main>'));
  const ls = db.prepare(LSEL + ' AND l.vendor_id=? ORDER BY l.id DESC').all(v.id);
  res.send(page(req, v.business_name, `<main class="wrap"><div class="prof">${img(v.logo, v.business_name, '🏪')}<div><h1>${esc(v.business_name)} <em class="tick">✔ Approved</em></h1><p class="mut">Vendor ID: <b>${esc(v.vendor_code)}</b>${v.rcount ? ' · ★ ' + v.rating + ' (' + v.rcount + ' reviews)' : ''} · ${esc(v.cname || '')}${v.location ? ' · ' + esc(v.location) : ''}</p><p>${esc(v.description)}</p><p>📞 ${esc(v.phone)} · ✉ ${esc(v.email)}</p><a class="btn line sm" href="/report?vendor=${v.id}">Report this vendor</a>${!req.user || req.user.role === 'buyer' ? `<form method="post" action="/chat/start">${csrf(req)}<input type="hidden" name="vendor_id" value="${v.id}"><button class="btn blue">💬 Message this business</button></form>` : ''}</div></div><h2>Products &amp; services</h2>${ls.length ? `<div class="grid">${ls.map(lcard).join('')}</div>` : '<p class="empty">No listings yet.</p>'}</main>`));
});
app.get('/listing/:id', (req, res) => {
  const l = db.prepare(LSEL + ' AND l.id=?').get(+req.params.id);
  if (!l) return res.status(404).send(page(req, 'Not found', '<main class="wrap"><h1>Listing not found</h1></main>'));
  res.send(page(req, l.title, `<main class="wrap two"><div class="big">${gallery(l)}</div><div><h1>${esc(l.title)}</h1><p class="price">${l.price ? naira(l.price) : 'Contact for price'}</p><p class="mut">${esc(l.cname || '')} · ${l.kind === 'service' ? 'Service' : (l.stock == null ? 'Available' : l.stock + ' in stock')}</p><p>${esc(l.description)}</p><p class="mut">${esc(l.details || '')}</p>
<p>Sold by <a href="/business/${l.vendor_id}"><b>${esc(l.business_name)}</b></a> (${esc(l.vendor_code)})</p>
${(l.kind === 'service' && !l.price) || (l.stock === 0) ? '' : `<form method="post" action="/cart/add" class="row">${csrf(req)}<input type="hidden" name="listing_id" value="${l.id}"><input type="number" name="qty" value="1" min="1" max="${l.stock || 99}" aria-label="Quantity"><button class="btn gold">Add to cart</button></form>`}
${!req.user || req.user.role === 'buyer' ? `<form method="post" action="/chat/start" class="row">${csrf(req)}<input type="hidden" name="vendor_id" value="${l.vendor_id}"><input type="hidden" name="listing_id" value="${l.id}"><button class="btn blue">💬 I want to buy this: message vendor</button></form>` : ''}
<p><a class="btn line sm" href="/report?listing=${l.id}">Report this listing</a></p></div></main>${reviewsBlock(req, l)}`));
});
const info = (t, b) => (req, res) => res.send(page(req, t, `<main class="wrap narrow"><h1>${t}</h1>${b}</main>`));
app.get('/about', info('About IRS Marketplace', '<p>IRS Marketplace is the campus marketplace of the International Relations Department, Enugu State University of Science and Technology. It connects students and local businesses so they can buy, sell and offer services in one trusted place.</p>'));
app.get('/contact', info('Contact &amp; reporting', '<p>Use the Report buttons on any listing or business page to raise a concern. For other enquiries, contact the International Relations Department, ESUT.</p>'));
app.get('/policy', info('Prohibited items &amp; policy', '<p>Illegal, counterfeit, stolen, fraudulent, dangerous or otherwise restricted goods and services are prohibited. Listings are subject to administrator moderation, and accounts may be suspended. A Vendor ID does not by itself prove a person\'s legal identity.</p>'));

// ---------- Auth ----------
const authForm = (req, title, inner) => page(req, title, `<main class="wrap narrow"><h1>${title}</h1><form method="post" class="form">${csrf(req)}${inner}</form></main>`);
app.get('/register', (req, res) => res.send(authForm(req, 'Create buyer account', '<label>Your name<input name="name" required maxlength="80"></label><label>Email<input type="email" name="email" required></label><label>Password (8+ characters)<input type="password" name="password" minlength="8" required></label><button class="btn blue">Create account</button><p>Selling instead? <a href="/vendor/apply">Apply as a vendor</a>. Already registered? <a href="/login">Log in</a>.</p>')));
app.post('/register', limiter, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), pw = String(req.body.password || '');
  if (!/^\S+@\S+\.\S+$/.test(email) || pw.length < 8) { flash(req, 'Enter a valid email and a password of at least 8 characters.'); return res.redirect('/register'); }
  if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) { flash(req, 'That email is already registered. Try logging in.'); return res.redirect('/login'); }
  const id = db.prepare("INSERT INTO users(email,pass,role,name,verified) VALUES(?,?, 'buyer',?,?)").run(email, bcrypt.hashSync(pw, 12), String(req.body.name || '').slice(0, 80), mailer ? 0 : 1).lastInsertRowid;
  if (mailer) { await mail(email, 'Verify your IRS Marketplace email', `Open this link to verify your email (valid 24 hours):\n${base(req)}/verify/${makeToken('verify', id, 24)}`); flash(req, 'Account created. Check your email for the verification link.'); }
  else flash(req, 'Account created. (Email verification is switched off until SMTP is configured.) You can log in now.');
  res.redirect('/login');
});
app.get('/verify/:t', (req, res) => {
  const t = useToken(req.params.t, 'verify');
  if (t) { db.prepare('UPDATE users SET verified=1 WHERE id=?').run(t.ref_id); db.prepare('UPDATE tokens SET used=1 WHERE hash=?').run(t.hash); flash(req, 'Email verified. You can log in.'); } else flash(req, 'That link is invalid or has expired.');
  res.redirect('/login');
});
app.get('/login', (req, res) => res.send(authForm(req, req.query.as === 'vendor' ? 'Vendor login' : 'Log in', `<input type="hidden" name="next" value="${esc(safeNext(req.query.next))}"><label>Email<input type="email" name="email" required></label><label>Password<input type="password" name="password" required></label><button class="btn blue">Log in</button><p><a href="/forgot">Forgot password?</a></p><p>New buyer? <a href="/register">Create an account</a>. Want to sell? <a href="/vendor/apply">Become a vendor</a>.</p>`)));
app.post('/login', limiter, (req, res) => {
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(String(req.body.email || '').trim().toLowerCase());
  if (!u || !bcrypt.compareSync(String(req.body.password || ''), u.pass) || !u.active) { flash(req, 'Incorrect email or password.'); return res.redirect('/login'); }
  if (!u.verified) { flash(req, 'Please verify your email first.'); return res.redirect('/login'); }
  req.session.uid = u.id;
  res.redirect(u.role === 'admin' ? '/admin' : u.role === 'vendor' ? '/vendor' : safeNext(req.body.next) || '/');
});
app.post('/logout', (req, res) => { req.session = null; res.redirect('/'); });

// ---------- Vendor application & activation ----------
app.get('/vendor/apply', (req, res) => {
  const cats = allCats();
  res.send(page(req, 'Become a vendor', `<main class="wrap narrow"><h1>Become a vendor</h1><p>Submit your details. The administrator reviews every application. If approved you receive a Vendor ID and a one-time activation link. We use this information only to run and moderate the marketplace.</p>
<form method="post" action="/vendor/apply?_csrf=${req.session.csrf}" enctype="multipart/form-data" class="form">
<label>Full name<input name="full_name" required></label><label>Business name<input name="business_name" required></label><label>Email<input type="email" name="email" required></label><label>Phone<input name="phone" required></label>
<label>Department<input name="department"></label><label>Level (if a student)<input name="level"></label>
<label>Business category<select name="category_id" required>${cats.map(c => `<option value="${c.id}">${c.parent_id ? '— ' : ''}${esc(c.name)}</option>`).join('')}</select></label>
<label>Not in the list? Suggest a category<input name="suggested"></label>
<label>Business description<textarea name="description" required rows="4"></textarea></label><label>Location or service area<input name="location"></label>
<label>Logo or photo (JPG/PNG/WebP, max 3MB)<input type="file" name="logo" accept="image/*"></label>
<label>Verification info (e.g. student ID or business registration; seen by administrator only)<textarea name="verification" rows="2" required></textarea></label>
<button class="btn blue">Submit application</button></form></main>`));
});
app.post('/vendor/apply', limiter, upload.single('logo'), (req, res) => {
  const b = req.body, email = String(b.email || '').trim().toLowerCase();
  if (!b.business_name || !b.full_name || !/^\S+@\S+\.\S+$/.test(email)) { flash(req, 'Please complete all required fields.'); return res.redirect('/vendor/apply'); }
  if (db.prepare("SELECT 1 FROM vendors WHERE email=? AND status!='rejected'").get(email)) { flash(req, 'An application with that email already exists.'); return res.redirect('/vendor/apply'); }
  const desc = String(b.description || '').slice(0, 1000) + (b.suggested ? `\n[Suggested category: ${String(b.suggested).slice(0, 80)}]` : '');
  db.prepare('INSERT INTO vendors(full_name,business_name,email,phone,department,level,category_id,description,location,logo,verification) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
    .run(b.full_name, b.business_name, email, b.phone, b.department, b.level, +b.category_id || null, desc, b.location, req.file?.filename || null, String(b.verification || '').slice(0, 500));
  res.send(page(req, 'Application received', '<main class="wrap narrow"><h1>Application received</h1><p>Your application is <b>pending</b>. You will receive your Vendor ID and activation link once the administrator approves it.</p></main>'));
});
app.get('/activate/:t', (req, res) => {
  if (!useToken(req.params.t, 'activate')) return res.send(page(req, 'Link expired', '<main class="wrap narrow"><h1>Link invalid or expired</h1><p>Ask the administrator for a new activation link.</p></main>'));
  res.send(authForm(req, 'Activate your vendor account', '<label>Create your password (8+ characters)<input type="password" name="password" minlength="8" required></label><button class="btn blue">Activate account</button>'));
});
app.post('/activate/:t', limiter, (req, res) => {
  const t = useToken(req.params.t, 'activate'), pw = String(req.body.password || '');
  if (!t || pw.length < 8) { flash(req, 'Link invalid, or password too short.'); return res.redirect('/activate/' + req.params.t); }
  db.transaction(() => {
    const v = db.prepare("SELECT * FROM vendors WHERE id=? AND status='approved' AND user_id IS NULL").get(t.ref_id);
    if (!v) throw new Error('bad');
    const uid = db.prepare("INSERT INTO users(email,pass,role,name,verified) VALUES(?,?, 'vendor',?,1)").run(v.email, bcrypt.hashSync(pw, 12), v.full_name).lastInsertRowid;
    db.prepare('UPDATE vendors SET user_id=? WHERE id=?').run(uid, v.id); db.prepare('UPDATE tokens SET used=1 WHERE hash=?').run(t.hash);
    audit(v.vendor_code, 'vendor_activated', v.business_name);
  })();
  flash(req, 'Account activated. Log in with your email and new password.'); res.redirect('/login?as=vendor');
});

// ---------- Cart & orders ----------
app.post('/cart/add', need('buyer'), (req, res) => {
  const l = db.prepare(LSEL + ' AND l.id=?').get(+req.body.listing_id), q = Math.max(1, Math.min(99, +req.body.qty || 1));
  if (l) { db.prepare('INSERT INTO cart_items VALUES(?,?,?) ON CONFLICT(user_id,listing_id) DO UPDATE SET qty=qty+excluded.qty').run(req.user.id, l.id, q); notify(vuid(l.vendor_id), `${req.user.name || 'A buyer'} added “${l.title}” to their cart and may want to buy it.`, '/vendor'); flash(req, 'Added to cart.'); }
  res.redirect('/cart');
});
const cartRows = uid => db.prepare(`SELECT ci.qty,l.id,l.title,l.price,l.stock,l.image,v.business_name FROM cart_items ci JOIN listings l ON l.id=ci.listing_id JOIN vendors v ON v.id=l.vendor_id WHERE ci.user_id=? AND l.status='active' AND ${publicV}`).all(uid);
app.get('/cart', need('buyer'), (req, res) => {
  const rows = cartRows(req.user.id), total = rows.reduce((s, r) => s + r.qty * (r.price || 0), 0);
  res.send(page(req, 'Cart', `<main class="wrap"><h1>Your cart</h1>${rows.length ? `<table>${rows.map(r => `<tr><td>${esc(r.title)}<br><span class="mut">${esc(r.business_name)}</span></td><td>${naira(r.price)}</td><td><form method="post" action="/cart/update" class="row">${csrf(req)}<input type="hidden" name="listing_id" value="${r.id}"><input type="number" name="qty" min="0" max="99" value="${r.qty}"><button class="btn line sm">Update</button></form></td><td>${naira(r.qty * (r.price || 0))}</td></tr>`).join('')}<tr><th colspan="3">Total</th><th>${naira(total)}</th></tr></table><a class="btn gold" href="/checkout">Checkout</a>` : '<p class="empty">Your cart is empty. <a href="/shop">Start shopping</a>.</p>'}</main>`));
});
app.post('/cart/update', need('buyer'), (req, res) => {
  const q = +req.body.qty; if (q > 0) db.prepare('UPDATE cart_items SET qty=? WHERE user_id=? AND listing_id=?').run(Math.min(q, 99), req.user.id, +req.body.listing_id); else db.prepare('DELETE FROM cart_items WHERE user_id=? AND listing_id=?').run(req.user.id, +req.body.listing_id);
  res.redirect('/cart');
});
app.get('/checkout', need('buyer'), (req, res) => {
  const rows = cartRows(req.user.id); if (!rows.length) return res.redirect('/cart');
  res.send(page(req, 'Checkout', `<main class="wrap narrow"><h1>Checkout</h1><p>Total: <b>${naira(rows.reduce((s, r) => s + r.qty * r.price, 0))}</b>. Items from different vendors become separate fulfilment records under one order.</p><form method="post" class="form">${csrf(req)}<label>Phone<input name="phone" required></label><label>Delivery address / pickup details<textarea name="address" required rows="3"></textarea></label><button class="btn gold">Place order</button></form><p class="mut">Your order will show as “awaiting payment” until payment is verified. Do not send money to personal accounts.</p></main>`));
});
app.post('/checkout', need('buyer'), (req, res) => {
  let ref; const vset = new Set();
  try {
    db.transaction(() => {
      const rows = db.prepare(`SELECT ci.qty,l.*,v.vendor_code FROM cart_items ci JOIN listings l ON l.id=ci.listing_id JOIN vendors v ON v.id=l.vendor_id WHERE ci.user_id=? AND l.status='active' AND ${publicV}`).all(req.user.id);
      if (!rows.length) throw new Error('empty');
      ref = 'IRS-' + new Date().toISOString().slice(2, 10).replace(/-/g, '') + '-' + crypto.randomBytes(3).toString('hex').toUpperCase();
      const oid = db.prepare('INSERT INTO orders(ref,buyer_id,total,phone,address) VALUES(?,?,?,?,?)').run(ref, req.user.id, rows.reduce((s, r) => s + r.qty * (r.price || 0), 0), String(req.body.phone).slice(0, 30), String(req.body.address).slice(0, 300)).lastInsertRowid;
      for (const r of rows) {
        vset.add(r.vendor_id);
        if (r.stock != null) { if (r.stock < r.qty) throw new Error('stock'); db.prepare('UPDATE listings SET stock=stock-? WHERE id=?').run(r.qty, r.id); }
        db.prepare('INSERT INTO order_items(order_id,vendor_id,vendor_code,listing_id,title,qty,unit_price) VALUES(?,?,?,?,?,?,?)').run(oid, r.vendor_id, r.vendor_code, r.id, r.title, r.qty, r.price || 0);
      }
      db.prepare('DELETE FROM cart_items WHERE user_id=?').run(req.user.id);
    })();
  } catch (e) { flash(req, e.message === 'stock' ? 'Some items are out of stock. Update your cart.' : 'Could not place the order.'); return res.redirect('/cart'); }
  vset.forEach(v => notify(vuid(v), `New order ${ref} from ${req.user.name || 'a buyer'}. Check your orders.`, '/vendor'));
  flash(req, 'Order placed: ' + ref); res.redirect('/orders');
});
app.get('/orders', need('buyer'), (req, res) => {
  const os = db.prepare('SELECT * FROM orders WHERE buyer_id=? ORDER BY id DESC').all(req.user.id);
  res.send(page(req, 'My orders', `<main class="wrap"><h1>My orders</h1>${os.length ? os.map(o => `<div class="box"><b>${o.ref}</b> · ${naira(o.total)} · payment: ${esc(o.payment_status.replace('_', ' '))}<table>${db.prepare('SELECT * FROM order_items WHERE order_id=?').all(o.id).map(i => `<tr><td>${esc(i.title)} ×${i.qty}</td><td>${esc(i.vendor_code)}</td><td>${esc(i.status.replace('_', ' '))}</td><td><a href="/report?vendor=${i.vendor_id}&order=${o.ref}">Report</a></td></tr>`).join('')}</table></div>`).join('') : '<p class="empty">No orders yet.</p>'}</main>`));
});


// ---------- Notifications & messaging ----------
const online = ts => Date.now() - (ts || 0) < 60000;
const chatAccess = (req, id) => {
  const t = db.prepare('SELECT t.*,v.business_name,v.user_id vuser,b.name bname,b.email bemail,b.last_seen bseen,vu.last_seen vseen FROM threads t JOIN vendors v ON v.id=t.vendor_id JOIN users b ON b.id=t.buyer_id LEFT JOIN users vu ON vu.id=v.user_id WHERE t.id=?').get(id);
  if (!t || !req.user || (t.buyer_id !== req.user.id && t.vuser !== req.user.id)) return null;
  t.meBuyer = t.buyer_id === req.user.id; t.otherName = t.meBuyer ? t.business_name : (t.bname || t.bemail.split('@')[0]); t.otherSeen = t.meBuyer ? t.vseen : t.bseen; return t;
};
app.get('/notifications', need('buyer', 'vendor'), (req, res) => {
  const ns = db.prepare('SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 60').all(req.user.id);
  db.prepare('UPDATE notifications SET seen=1 WHERE user_id=?').run(req.user.id);
  res.send(page(req, 'Notifications', `<main class="wrap narrow"><h1>Notifications</h1>${ns.map(n => `<a class="box nt ${n.seen ? '' : 'new'}" href="${esc(n.link)}">${esc(n.text)}<br><span class="mut">${n.created}</span></a>`).join('') || '<p class="empty">Nothing yet.</p>'}</main>`));
});
app.post('/chat/start', need('buyer'), (req, res) => {
  const v = db.prepare(`SELECT v.* FROM vendors v WHERE v.id=? AND ${publicV}`).get(+req.body.vendor_id); if (!v) return res.sendStatus(404);
  const l = db.prepare('SELECT * FROM listings WHERE id=? AND vendor_id=?').get(+req.body.listing_id, v.id);
  let t = db.prepare('SELECT * FROM threads WHERE buyer_id=? AND vendor_id=?').get(req.user.id, v.id);
  if (!t) t = { id: db.prepare('INSERT INTO threads(buyer_id,vendor_id,listing_id) VALUES(?,?,?)').run(req.user.id, v.id, l?.id || null).lastInsertRowid };
  if (l) {
    db.prepare('INSERT INTO messages(thread_id,sender_id,body) VALUES(?,?,?)').run(t.id, req.user.id, `Hi, I'm interested in buying “${l.title}” (${l.price ? naira(l.price) : 'price on request'}). Is it available?`);
    notify(v.user_id, `${req.user.name || 'A buyer'} wants to buy “${l.title}”. Reply in Messages.`, '/messages/' + t.id);
  }
  res.redirect('/messages/' + t.id);
});
app.get('/messages', need('buyer', 'vendor'), (req, res) => {
  const col = req.user.role === 'vendor' ? 't.vendor_id=?' : 't.buyer_id=?', key = req.user.role === 'vendor' ? req.vendor?.id : req.user.id;
  const ts = db.prepare(`SELECT t.id FROM threads t WHERE ${col} ORDER BY (SELECT MAX(id) FROM messages WHERE thread_id=t.id) DESC`).all(key).map(r => chatAccess(req, r.id)).filter(Boolean);
  res.send(page(req, 'Messages', `<main class="wrap narrow"><h1>Messages</h1>${ts.map(t => { const m = db.prepare('SELECT * FROM messages WHERE thread_id=? ORDER BY id DESC LIMIT 1').get(t.id); return `<a class="box nt" href="/messages/${t.id}"><b>${esc(t.otherName)}</b> <span class="dot ${online(t.otherSeen) ? 'on' : ''}"></span> <span class="mut">${online(t.otherSeen) ? 'online' : 'offline'}</span><br>${esc((m?.body || 'No messages yet').slice(0, 90))}</a>`; }).join('') || '<p class="empty">No conversations yet. Open a product or business and tap “Message”.</p>'}</main>`));
});
app.get('/messages/:id', need('buyer', 'vendor'), (req, res) => {
  const t = chatAccess(req, +req.params.id); if (!t) return res.sendStatus(404);
  db.prepare('UPDATE notifications SET seen=1 WHERE user_id=? AND link=?').run(req.user.id, '/messages/' + t.id);
  const ms = db.prepare('SELECT * FROM messages WHERE thread_id=? ORDER BY id').all(t.id), last = ms.length ? ms[ms.length - 1].id : 0;
  res.send(page(req, 'Chat', `<main class="wrap narrow"><p><a href="/messages">← All messages</a></p><h1>${esc(t.otherName)} <small><span id="dot" class="dot ${online(t.otherSeen) ? 'on' : ''}"></span> <span id="st" class="mut">${online(t.otherSeen) ? 'online' : 'offline'}</span></small></h1>
<div id="log" class="chat" aria-live="polite">${ms.map(m => `<div class="msg ${m.sender_id === req.user.id ? 'me' : ''}" data-id="${m.id}">${esc(m.body)}<small>${m.created.slice(11, 16)}</small></div>`).join('')}</div>
<form id="f" class="row chatf"><input name="body" maxlength="1000" placeholder="Type a message…" autocomplete="off" required aria-label="Message"><button class="btn blue">Send</button></form>
<p class="mut">Messages are visible to you and the other person. Keep payments on the platform and never share passwords. Report suspicious behaviour.</p></main>
<script>(function(){var log=document.getElementById('log'),last=${last},id=${t.id},csrf=${JSON.stringify(req.session.csrf)};
function add(m){var d=document.createElement('div');d.className='msg'+(m.mine?' me':'');d.dataset.id=m.id;d.textContent=m.body;var s=document.createElement('small');s.textContent=m.time;d.appendChild(s);log.appendChild(d);last=m.id;log.scrollTop=log.scrollHeight}
function poll(){fetch('/messages/'+id+'/poll?after='+last,{credentials:'same-origin'}).then(function(r){return r.json()}).then(function(d){d.messages.forEach(add);document.getElementById('st').textContent=d.online?'online':'offline';document.getElementById('dot').className='dot'+(d.online?' on':'')}).catch(function(){})}
document.getElementById('f').addEventListener('submit',function(e){e.preventDefault();var i=this.body,b=i.value.trim();if(!b)return;i.value='';fetch('/messages/'+id,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'_csrf='+encodeURIComponent(csrf)+'&body='+encodeURIComponent(b)}).then(poll)});
log.scrollTop=log.scrollHeight;setInterval(poll,3000)})();</script>`));
});
const chatLimit = rateLimit({ windowMs: 60e3, max: 40, standardHeaders: true, legacyHeaders: false });
app.get('/messages/:id/poll', need('buyer', 'vendor'), (req, res) => {
  const t = chatAccess(req, +req.params.id); if (!t) return res.sendStatus(404);
  const ms = db.prepare('SELECT * FROM messages WHERE thread_id=? AND id>? ORDER BY id').all(t.id, +req.query.after || 0).map(m => ({ id: m.id, body: m.body, mine: m.sender_id === req.user.id, time: m.created.slice(11, 16) }));
  if (ms.some(m => !m.mine)) db.prepare('UPDATE notifications SET seen=1 WHERE user_id=? AND link=?').run(req.user.id, '/messages/' + t.id);
  res.json({ messages: ms, online: online(t.otherSeen) });
});
app.post('/messages/:id', need('buyer', 'vendor'), chatLimit, (req, res) => {
  const t = chatAccess(req, +req.params.id), body = String(req.body.body || '').trim().slice(0, 1000); if (!t || !body) return res.sendStatus(400);
  db.prepare('INSERT INTO messages(thread_id,sender_id,body) VALUES(?,?,?)').run(t.id, req.user.id, body);
  const other = t.meBuyer ? t.vuser : t.buyer_id, link = '/messages/' + t.id;
  if (other && !db.prepare('SELECT 1 FROM notifications WHERE user_id=? AND link=? AND seen=0').get(other, link)) notify(other, `New message from ${t.meBuyer ? (req.user.name || 'a buyer') : t.business_name}.`, link);
  res.sendStatus(204);
});

// ---------- Reports ----------
app.get('/report', need('buyer'), (req, res) => res.send(page(req, 'Report', `<main class="wrap narrow"><h1>Submit a report</h1><form method="post" class="form">${csrf(req)}<input type="hidden" name="vendor" value="${+req.query.vendor || ''}"><input type="hidden" name="listing" value="${+req.query.listing || ''}"><label>Order reference (if any)<input name="order" value="${esc(req.query.order)}"></label><label>Reason<select name="reason"><option>Suspected scam</option><option>Item not delivered</option><option>Counterfeit or prohibited item</option><option>Misleading listing</option><option>Other</option></select></label><label>What happened?<textarea name="description" rows="4" required></textarea></label><button class="btn blue">Send report</button></form></main>`)));
app.post('/report', need('buyer'), (req, res) => {
  let vid = +req.body.vendor || null; const lid = +req.body.listing || null;
  if (!vid && lid) vid = db.prepare('SELECT vendor_id FROM listings WHERE id=?').get(lid)?.vendor_id;
  db.prepare('INSERT INTO complaints(buyer_id,vendor_id,listing_id,order_ref,reason,description) VALUES(?,?,?,?,?,?)').run(req.user.id, vid, lid, req.body.order, req.body.reason, String(req.body.description).slice(0, 1500));
  flash(req, 'Report sent. The administrator will review it.'); res.redirect('/');
});

// ---------- Vendor dashboard ----------
const catOpts = (sel) => allCats().map(c => `<option value="${c.id}" ${sel === c.id ? 'selected' : ''}>${c.parent_id ? '— ' : ''}${esc(c.name)}</option>`).join('');
const listingForm = (req, l = {}) => `<form method="post" action="/vendor/listings${l.id ? '/' + l.id : ''}?_csrf=${req.session.csrf}" enctype="multipart/form-data" class="form"><label>Title<input name="title" required value="${esc(l.title)}"></label><label>Type<select name="kind"><option value="product">Physical product</option><option value="service" ${l.kind === 'service' ? 'selected' : ''}>Service</option></select></label><label>Category<select name="category_id">${catOpts(l.category_id)}</select></label><label>Description<textarea name="description" rows="4" required>${esc(l.description)}</textarea></label><label>Price (₦, leave empty for “contact for price”)<input type="number" name="price" min="0" value="${l.price || ''}"></label><label>Stock (products only; empty = unlimited)<input type="number" name="stock" min="0" value="${l.stock ?? ''}"></label><label>Delivery / service details<input name="details" value="${esc(l.details)}"></label><label>Photos (up to 5; JPG/PNG/WebP, max 3MB each)<input type="file" name="images" accept="image/*" multiple></label><button class="btn blue">Save listing</button></form>`;
app.get('/vendor', ...needVendor, (req, res) => {
  const v = req.vendor, ls = db.prepare("SELECT * FROM listings WHERE vendor_id=? AND status!='removed' ORDER BY id DESC").all(v.id);
  const its = db.prepare('SELECT i.*,o.ref,o.phone,o.address,o.payment_status FROM order_items i JOIN orders o ON o.id=i.order_id WHERE i.vendor_id=? ORDER BY i.id DESC').all(v.id);
  const next = { payment_confirmed: 'processing', processing: 'dispatched', dispatched: 'completed' };
  res.send(page(req, 'Vendor dashboard', `<main class="wrap"><h1>${esc(v.business_name)}</h1><p class="mut">Vendor ID: <b>${esc(v.vendor_code)}</b> · Status: ${esc(v.status)} · Orders: ${its.length} · Sales confirmed: ${naira(its.filter(i => ['payment_confirmed', 'processing', 'dispatched', 'completed'].includes(i.status)).reduce((s, i) => s + i.qty * i.unit_price, 0))}</p>
<h2>Confirmed sales, last 14 days (₦)</h2>${bars(salesSeries('i.vendor_id=?', [v.id]), short)}<h2>My listings <a class="btn gold sm" href="/vendor/listings/new">+ New listing</a></h2><table>${ls.map(l => `<tr><td>${esc(l.title)}</td><td>${l.price ? naira(l.price) : '-'}</td><td>${l.status}</td><td><a href="/vendor/listings/${l.id}/edit">Edit</a></td><td><form method="post" action="/vendor/listings/${l.id}/status" class="row">${csrf(req)}<button class="btn line sm" name="s" value="${l.status === 'active' ? 'paused' : 'active'}">${l.status === 'active' ? 'Pause' : 'Resume'}</button><button class="btn line sm" name="s" value="removed">Remove</button></form></td></tr>`).join('') || '<tr><td>No listings yet.</td></tr>'}</table>
<h2>Orders for my business</h2><table>${its.map(i => `<tr><td>${i.ref}</td><td>${esc(i.title)} ×${i.qty}</td><td>${esc(i.phone)}<br>${esc(i.address)}</td><td>${esc(i.status.replace('_', ' '))}</td><td>${next[i.status] ? `<form method="post" action="/vendor/items/${i.id}" class="row">${csrf(req)}<button class="btn blue sm" name="s" value="${next[i.status]}">Mark ${next[i.status]}</button></form>` : (i.status === 'awaiting_payment' ? '<span class="mut">Waiting for payment</span>' : '')}</td></tr>`).join('') || '<tr><td>No orders yet.</td></tr>'}</table></main>`));
});
app.get('/vendor/listings/new', ...needVendor, (req, res) => res.send(page(req, 'New listing', `<main class="wrap narrow"><h1>New listing</h1>${listingForm(req)}</main>`)));
app.get('/vendor/listings/:id/edit', ...needVendor, (req, res) => {
  const l = db.prepare('SELECT * FROM listings WHERE id=? AND vendor_id=?').get(+req.params.id, req.vendor.id);
  if (!l) return res.sendStatus(404); res.send(page(req, 'Edit listing', `<main class="wrap narrow"><h1>Edit listing</h1>${listingForm(req, l)}${imgManager(req, l)}</main>`));
});
const lvals = (b, f) => [String(b.title).slice(0, 120), String(b.description).slice(0, 2000), +b.category_id || null, b.kind === 'service' ? 'service' : 'product', b.price === '' ? null : Math.max(0, +b.price || 0), b.stock === '' || b.kind === 'service' ? null : Math.max(0, +b.stock || 0), String(b.details || '').slice(0, 300)];
app.post('/vendor/listings', ...needVendor, upload.array('images', 5), (req, res) => {
  const id = db.prepare('INSERT INTO listings(vendor_id,title,description,category_id,kind,price,stock,details,image) VALUES(?,?,?,?,?,?,?,?,?)').run(req.vendor.id, ...lvals(req.body), req.files?.[0]?.filename || null).lastInsertRowid;
  saveImgs(id, req.files, 5);
  audit(req.vendor.vendor_code, 'listing_created', `#${id} ${req.body.title}`); flash(req, 'Listing published.'); res.redirect('/vendor');
});
app.post('/vendor/listings/:id', ...needVendor, upload.array('images', 5), (req, res) => {
  const old = db.prepare('SELECT * FROM listings WHERE id=? AND vendor_id=?').get(+req.params.id, req.vendor.id); if (!old) return res.sendStatus(404);
  db.prepare('UPDATE listings SET title=?,description=?,category_id=?,kind=?,price=?,stock=?,details=?,image=COALESCE(image,?) WHERE id=?').run(...lvals(req.body), req.files?.[0]?.filename || null, old.id);
  saveImgs(old.id, req.files, 5);
  audit(req.vendor.vendor_code, 'listing_edited', `#${old.id} was "${old.title}" ${old.price}; now "${req.body.title}" ${req.body.price}`); flash(req, 'Listing updated.'); res.redirect('/vendor');
});
app.post('/vendor/listings/:id/status', ...needVendor, (req, res) => {
  const s = ['active', 'paused', 'removed'].includes(req.body.s) ? req.body.s : null;
  if (s && db.prepare('UPDATE listings SET status=? WHERE id=? AND vendor_id=?').run(s, +req.params.id, req.vendor.id).changes) audit(req.vendor.vendor_code, 'listing_' + s, '#' + req.params.id);
  res.redirect('/vendor');
});
app.post('/vendor/items/:id', ...needVendor, (req, res) => {
  const next = { payment_confirmed: 'processing', processing: 'dispatched', dispatched: 'completed' };
  const i = db.prepare('SELECT * FROM order_items WHERE id=? AND vendor_id=?').get(+req.params.id, req.vendor.id);
  if (i && next[i.status] === req.body.s) { db.prepare("UPDATE order_items SET status=?,updated=CURRENT_TIMESTAMP WHERE id=?").run(req.body.s, i.id); audit(req.vendor.vendor_code, 'order_status', `item #${i.id} -> ${req.body.s}`); }
  res.redirect('/vendor');
});

// ---------- Admin ----------
const adm = need('admin');
const tbl = (head, rows) => `<div class="scroll"><table><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr>${rows.join('') || '<tr><td>Nothing here yet.</td></tr>'}</table></div>`;
const anav = '<p class="tabs"><a href="/admin">Overview</a><a href="/admin/buyers">Buyers</a><a href="/admin/vendors">Vendors</a><a href="/admin/listings">Listings</a><a href="/admin/categories">Categories</a><a href="/admin/orders">Orders</a><a href="/admin/complaints">Complaints</a><a href="/admin/analytics">Analytics</a><a href="/admin/audit">Audit log</a></p>';
const ap = (req, t, b) => page(req, 'Admin', `<main class="wrap"><h1>Admin: ${t}</h1>${anav}${b}</main>`);
app.get('/admin', adm, (req, res) => {
  const c = q => db.prepare(q).get().n;
  res.send(ap(req, 'Overview', `<div class="stats">${[['Buyers', c("SELECT COUNT(*) n FROM users WHERE role='buyer'")], ['Approved vendors', c("SELECT COUNT(*) n FROM vendors WHERE status='approved'")], ['Pending applications', c("SELECT COUNT(*) n FROM vendors WHERE status='pending'")], ['Active listings', c("SELECT COUNT(*) n FROM listings WHERE status='active'")], ['Orders', c('SELECT COUNT(*) n FROM orders')], ['Open complaints', c("SELECT COUNT(*) n FROM complaints WHERE status!='resolved'")]].map(s => `<a class="stat" href="${{ 'Buyers': '/admin/buyers', 'Approved vendors': '/admin/vendors?status=approved', 'Pending applications': '/admin/vendors?status=pending', 'Active listings': '/admin/listings?status=active', 'Orders': '/admin/orders', 'Open complaints': '/admin/complaints?open=1' }[s[0]]}"><b>${s[1]}</b>${s[0]}${s[0] === 'Pending applications' && s[1] ? ' → review now' : ' →'}</a>`).join('')}</div>`));
});
app.get('/admin/vendors', adm, (req, res) => {
  const q = '%' + (req.query.q || '') + '%';
  const link = req.session.link; req.session.link = null;
  const st = ['pending', 'approved', 'rejected', 'suspended'].includes(req.query.status) ? req.query.status : null;
  const vs = db.prepare('SELECT * FROM vendors WHERE (business_name LIKE ? OR full_name LIKE ? OR email LIKE ? OR vendor_code LIKE ?) AND (? IS NULL OR status=?) ORDER BY status=\'pending\' DESC,id DESC').all(q, q, q, q, st, st);
  const act = (v, a, l, extra = '') => `<form method="post" action="/admin/vendors/${v.id}/${a}" class="row">${csrf(req)}${extra}<button class="btn line sm">${l}</button></form>`;
  res.send(ap(req, 'Vendors', `${link ? `<div class="box"><b>Activation link</b> (send to the vendor; single-use, valid 48 hours):<br><code>${esc(link)}</code></div>` : ''}<p class="tabs">${[['', 'All'], ['pending', 'Pending'], ['approved', 'Approved'], ['suspended', 'Suspended'], ['rejected', 'Rejected']].map(x => `<a href="/admin/vendors${x[0] ? '?status=' + x[0] : ''}" ${(st || '') === x[0] ? 'style="background:var(--royal);color:#fff"' : ''}>${x[1]}</a>`).join('')}</p><form class="filters"><input type="hidden" name="status" value="${st || ''}"><input name="q" value="${esc(req.query.q)}" placeholder="Search name, business, email or Vendor ID"><button class="btn blue">Search</button></form>` +
    tbl(['ID', 'Business / person', 'Contact', 'Details', 'Status', 'Actions'], vs.map(v => `<tr><td>${esc(v.vendor_code || '-')}</td><td>${esc(v.business_name)}<br>${esc(v.full_name)}</td><td>${esc(v.email)}<br>${esc(v.phone)}</td><td>${esc(v.department)} ${esc(v.level)}<br>${esc(v.description).slice(0, 120)}<br><i>Verification: ${esc(v.verification)}</i></td><td>${v.status}${v.reason ? '<br>' + esc(v.reason) : ''}</td><td>${v.status === 'pending' ? act(v, 'approve', 'Approve') + act(v, 'reject', 'Reject', '<input name="reason" placeholder="Internal reason" required>') : ''}${v.status === 'approved' ? act(v, 'suspend', 'Suspend', '<input name="reason" placeholder="Reason" required>') + (!v.user_id ? act(v, 'relink', 'New activation link') : act(v, 'resetlink', 'Password reset link')) : ''}${v.status === 'suspended' ? act(v, 'reactivate', 'Reactivate') : ''}</td></tr>`))));
});
app.post('/admin/vendors/:id/:a', adm, async (req, res) => {
  const v = db.prepare('SELECT * FROM vendors WHERE id=?').get(+req.params.id), a = req.params.a; if (!v) return res.sendStatus(404);
  const mk = async code => { const link = base(req) + '/activate/' + makeToken('activate', v.id, 48); req.session.link = link; await mail(v.email, 'Your IRS Marketplace vendor account', `Your application was approved.\nVendor ID: ${code}\nActivate your account and create a password (single-use link, valid 48 hours):\n${link}`); };
  if (a === 'approve' && v.status === 'pending') {
    const code = db.transaction(() => { db.prepare("UPDATE counters SET n=n+1 WHERE k='vendor'").run(); const c = 'VND-' + String(db.prepare("SELECT n FROM counters WHERE k='vendor'").get().n).padStart(4, '0'); db.prepare("UPDATE vendors SET status='approved',vendor_code=? WHERE id=?").run(c, v.id); return c; }).immediate();
    audit(req.user.email, 'vendor_approved', `${code} ${v.business_name}`); await mk(code); flash(req, `Approved as ${code}.`);
  } else if (a === 'relink' && v.status === 'approved' && !v.user_id) { await mk(v.vendor_code); }
  else if (a === 'resetlink' && v.user_id) { req.session.link = base(req) + '/reset/' + makeToken('reset', v.user_id, 1); audit(req.user.email, 'reset_link_issued', v.vendor_code); }
  else if (a === 'reject' && v.status === 'pending') { db.prepare("UPDATE vendors SET status='rejected',reason=? WHERE id=?").run(req.body.reason, v.id); audit(req.user.email, 'vendor_rejected', `${v.business_name}: ${req.body.reason}`); }
  else if (a === 'suspend' && v.status === 'approved') { db.prepare("UPDATE vendors SET status='suspended',reason=? WHERE id=?").run(req.body.reason, v.id); audit(req.user.email, 'vendor_suspended', `${v.vendor_code}: ${req.body.reason}`); }
  else if (a === 'reactivate' && v.status === 'suspended') { db.prepare("UPDATE vendors SET status='approved' WHERE id=?").run(v.id); audit(req.user.email, 'vendor_reactivated', v.vendor_code); }
  res.redirect('/admin/vendors');
});
app.get('/admin/listings', adm, (req, res) => {
  const ls = db.prepare('SELECT l.*,v.business_name,v.vendor_code FROM listings l JOIN vendors v ON v.id=l.vendor_id WHERE (? IS NULL OR l.status=?) ORDER BY l.id DESC LIMIT 200').all(req.query.status === 'active' ? 'active' : null, req.query.status === 'active' ? 'active' : null);
  res.send(ap(req, 'Listings', tbl(['Listing', 'Vendor', 'Price', 'Status', 'Actions'], ls.map(l => `<tr><td>#${l.id} ${esc(l.title)}</td><td>${esc(l.vendor_code)} ${esc(l.business_name)}</td><td>${l.price ? naira(l.price) : '-'}</td><td>${l.status}${l.featured ? ' ★' : ''}</td><td><form method="post" action="/admin/listings/${l.id}" class="row">${csrf(req)}<button class="btn line sm" name="a" value="feature">${l.featured ? 'Unfeature' : 'Feature'}</button><button class="btn line sm" name="a" value="${l.status === 'active' ? 'pause' : 'resume'}">${l.status === 'active' ? 'Take down' : 'Restore'}</button></form></td></tr>`))));
});
app.post('/admin/listings/:id', adm, (req, res) => {
  const id = +req.params.id, a = req.body.a;
  if (a === 'feature') db.prepare('UPDATE listings SET featured=1-featured WHERE id=?').run(id); else if (a === 'pause') db.prepare("UPDATE listings SET status='paused' WHERE id=?").run(id); else if (a === 'resume') db.prepare("UPDATE listings SET status='active' WHERE id=?").run(id);
  audit(req.user.email, 'listing_' + a, '#' + id); res.redirect('/admin/listings');
});
app.get('/admin/categories', adm, (req, res) => {
  const cs = db.prepare('SELECT c.*,p.name pname FROM categories c LEFT JOIN categories p ON p.id=c.parent_id ORDER BY COALESCE(c.parent_id,c.id),c.parent_id IS NOT NULL').all();
  res.send(ap(req, 'Categories', `<form method="post" action="/admin/categories" class="filters">${csrf(req)}<input name="name" placeholder="New category name" required><select name="parent_id"><option value="">Top-level category</option>${cs.filter(c => !c.parent_id).map(c => `<option value="${c.id}">Subcategory of ${esc(c.name)}</option>`).join('')}</select><button class="btn blue">Add</button></form>` +
    tbl(['Name', 'Parent', 'Active', ''], cs.map(c => `<tr><td>${esc(c.name)}</td><td>${esc(c.pname || '')}</td><td>${c.active ? 'Yes' : 'No'}</td><td><form method="post" action="/admin/categories/${c.id}" class="row">${csrf(req)}<input name="name" value="${esc(c.name)}"><button class="btn line sm" name="a" value="rename">Rename</button><button class="btn line sm" name="a" value="toggle">${c.active ? 'Deactivate' : 'Activate'}</button></form></td></tr>`))));
});
app.post('/admin/categories', adm, (req, res) => { db.prepare('INSERT INTO categories(name,parent_id) VALUES(?,?)').run(String(req.body.name).slice(0, 80), +req.body.parent_id || null); audit(req.user.email, 'category_added', req.body.name); res.redirect('/admin/categories'); });
app.post('/admin/categories/:id', adm, (req, res) => {
  if (req.body.a === 'rename') db.prepare('UPDATE categories SET name=? WHERE id=?').run(String(req.body.name).slice(0, 80), +req.params.id); else db.prepare('UPDATE categories SET active=1-active WHERE id=?').run(+req.params.id);
  audit(req.user.email, 'category_' + req.body.a, '#' + req.params.id); res.redirect('/admin/categories');
});
app.get('/admin/orders', adm, (req, res) => {
  const its = db.prepare('SELECT i.*,o.ref,o.payment_status,o.buyer_id,u.email FROM order_items i JOIN orders o ON o.id=i.order_id JOIN users u ON u.id=o.buyer_id ORDER BY i.id DESC LIMIT 300').all();
  res.send(ap(req, 'Orders', '<p class="mut">Until a payment gateway (Paystack/Flutterwave) is connected, confirm payments here after verifying them yourself. Every confirmation is audit-logged.</p>' + tbl(['Order', 'Buyer', 'Item', 'Vendor ID', 'Total', 'Payment', 'Status', ''], its.map(i => `<tr><td>${i.ref}</td><td>#${i.buyer_id} ${esc(i.email)}</td><td>${esc(i.title)} ×${i.qty} (listing #${i.listing_id})</td><td>${esc(i.vendor_code)}</td><td>${naira(i.qty * i.unit_price)}</td><td>${i.payment_status}</td><td>${i.status}</td><td>${i.payment_status !== 'confirmed' ? `<form method="post" action="/admin/orders/${i.order_id}/confirm" class="row">${csrf(req)}<input name="payment_ref" placeholder="Payment reference" required><button class="btn blue sm">Confirm payment</button></form>` : ''}</td></tr>`))));
});
app.post('/admin/orders/:id/confirm', adm, (req, res) => {
  db.transaction(() => { db.prepare("UPDATE orders SET payment_status='confirmed',payment_ref=? WHERE id=?").run(String(req.body.payment_ref).slice(0, 80), +req.params.id); db.prepare("UPDATE order_items SET status='payment_confirmed' WHERE order_id=? AND status='awaiting_payment'").run(+req.params.id); audit(req.user.email, 'payment_confirmed', `order #${req.params.id} ref ${req.body.payment_ref}`); })();
  res.redirect('/admin/orders');
});
app.get('/admin/complaints', adm, (req, res) => {
  const cs = db.prepare('SELECT c.*,u.email,v.business_name,v.vendor_code FROM complaints c LEFT JOIN users u ON u.id=c.buyer_id LEFT JOIN vendors v ON v.id=c.vendor_id WHERE (? = 0 OR c.status!=\'resolved\') ORDER BY c.status=\'resolved\',c.id DESC').all(req.query.open ? 1 : 0);
  res.send(ap(req, 'Complaints', tbl(['#', 'From', 'Vendor / listing', 'Reason', 'Status & notes', 'Update'], cs.map(c => `<tr><td>${c.id}<br>${c.created.slice(0, 10)}</td><td>${esc(c.email)}<br>${esc(c.order_ref)}</td><td>${esc(c.vendor_code || '')} ${esc(c.business_name || '')}<br>${c.listing_id ? 'listing #' + c.listing_id : ''}</td><td>${esc(c.reason)}<br>${esc(c.description)}</td><td>${c.status}<br><pre>${esc(c.notes)}</pre></td><td><form method="post" action="/admin/complaints/${c.id}" class="col">${csrf(req)}<select name="status">${['open', 'investigating', 'resolved'].map(s => `<option ${s === c.status ? 'selected' : ''}>${s}</option>`).join('')}</select><input name="note" placeholder="Add note"><button class="btn blue sm">Save</button></form></td></tr>`))));
});
app.post('/admin/complaints/:id', adm, (req, res) => {
  const note = req.body.note ? `\n[${new Date().toISOString().slice(0, 16)} ${req.user.email}] ${String(req.body.note).slice(0, 500)}` : '';
  db.prepare('UPDATE complaints SET status=?,notes=notes||? WHERE id=?').run(['open', 'investigating', 'resolved'].includes(req.body.status) ? req.body.status : 'open', note, +req.params.id);
  audit(req.user.email, 'complaint_updated', `#${req.params.id} -> ${req.body.status}`); res.redirect('/admin/complaints');
});
app.get('/admin/audit', adm, (req, res) => res.send(ap(req, 'Audit log', tbl(['When', 'Actor', 'Action', 'Detail'], db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 300').all().map(a => `<tr><td>${a.created}</td><td>${esc(a.actor)}</td><td>${esc(a.action)}</td><td>${esc(a.detail)}</td></tr>`)))));


// ---------- Password reset ----------
app.get('/forgot', (req, res) => res.send(authForm(req, 'Reset your password', '<label>Your account email<input type="email" name="email" required></label><button class="btn blue">Send reset link</button>')));
app.post('/forgot', limiter, async (req, res) => {
  const u = db.prepare('SELECT * FROM users WHERE email=? AND active=1').get(String(req.body.email || '').trim().toLowerCase());
  if (u) await mail(u.email, 'Reset your IRS Marketplace password', `Open this link to choose a new password (valid 1 hour). If you did not ask for this, ignore this email.\n${base(req)}/reset/${makeToken('reset', u.id, 1)}`);
  flash(req, 'If that email has an account, a reset link has been sent.'); res.redirect('/login');
});
app.get('/reset/:t', (req, res) => {
  if (!useToken(req.params.t, 'reset')) { flash(req, 'That reset link is invalid or has expired.'); return res.redirect('/forgot'); }
  res.send(authForm(req, 'Choose a new password', '<label>New password (8+ characters)<input type="password" name="password" minlength="8" required></label><button class="btn blue">Save password</button>'));
});
app.post('/reset/:t', limiter, (req, res) => {
  const t = useToken(req.params.t, 'reset'), pw = String(req.body.password || '');
  if (!t || pw.length < 8) { flash(req, 'Link invalid or expired, or password too short.'); return res.redirect('/forgot'); }
  db.prepare('UPDATE users SET pass=? WHERE id=?').run(bcrypt.hashSync(pw, 12), t.ref_id); db.prepare('UPDATE tokens SET used=1 WHERE hash=?').run(t.hash);
  audit('user#' + t.ref_id, 'password_reset', ''); flash(req, 'Password changed. Log in with your new password.'); res.redirect('/login');
});

// ---------- Reviews, photos, analytics ----------
app.post('/listing/:id/review', need('buyer'), (req, res) => {
  const l = db.prepare('SELECT * FROM listings WHERE id=?').get(+req.params.id);
  const ok = l && db.prepare("SELECT 1 FROM order_items i JOIN orders o ON o.id=i.order_id WHERE o.buyer_id=? AND i.listing_id=? AND i.status='completed'").get(req.user.id, l.id) && !db.prepare('SELECT 1 FROM reviews WHERE buyer_id=? AND listing_id=?').get(req.user.id, l.id);
  if (!ok) { flash(req, 'You can review a product once, after your order is completed.'); return res.redirect(l ? '/listing/' + l.id : '/'); }
  db.prepare('INSERT INTO reviews(listing_id,vendor_id,buyer_id,rating,comment) VALUES(?,?,?,?,?)').run(l.id, l.vendor_id, req.user.id, Math.min(5, Math.max(1, +req.body.rating || 5)), String(req.body.comment || '').slice(0, 600));
  notify(vuid(l.vendor_id), `New review on “${l.title}”.`, '/listing/' + l.id); flash(req, 'Thanks for your review.'); res.redirect('/listing/' + l.id);
});
app.post('/admin/reviews/:id/delete', adm, (req, res) => {
  const r = db.prepare('SELECT * FROM reviews WHERE id=?').get(+req.params.id);
  if (r) { db.prepare('DELETE FROM reviews WHERE id=?').run(r.id); audit(req.user.email, 'review_removed', `#${r.id} on listing #${r.listing_id}: ${r.comment}`); }
  res.redirect(r ? '/listing/' + r.listing_id : '/');
});
app.post('/vendor/listings/:id/images/:img', ...needVendor, (req, res) => {
  const l = db.prepare('SELECT * FROM listings WHERE id=? AND vendor_id=?').get(+req.params.id, req.vendor.id); if (!l) return res.sendStatus(404);
  const im = db.prepare('SELECT * FROM listing_images WHERE id=? AND listing_id=?').get(+req.params.img, l.id);
  if (im) {
    db.prepare('DELETE FROM listing_images WHERE id=?').run(im.id);
    if (l.image === im.file) db.prepare('UPDATE listings SET image=(SELECT file FROM listing_images WHERE listing_id=? ORDER BY id LIMIT 1) WHERE id=?').run(l.id, l.id);
    fs.unlink(path.join(UP, im.file), () => {}); audit(req.vendor.vendor_code, 'listing_photo_deleted', `#${l.id}`);
  }
  res.redirect(`/vendor/listings/${l.id}/edit`);
});
app.get('/admin/analytics', adm, (req, res) => {
  const top = db.prepare(`SELECT v.business_name n1, SUM(i.qty*i.unit_price) n2 FROM order_items i JOIN vendors v ON v.id=i.vendor_id WHERE i.status IN ${PAID} GROUP BY v.id ORDER BY n2 DESC LIMIT 8`).all().map(r => [r.n1, r.n2]);
  const cats = db.prepare("SELECT c.name n1, COUNT(*) n2 FROM listings l JOIN categories c ON c.id=l.category_id WHERE l.status='active' GROUP BY c.id ORDER BY n2 DESC LIMIT 8").all().map(r => [r.n1, r.n2]);
  res.send(ap(req, 'Analytics', `<h2>Orders per day (last 14 days)</h2>${bars(series("SELECT substr(created,1,10) d, COUNT(*) n FROM orders WHERE created>=date('now','-13 day') GROUP BY d"))}
<h2>Confirmed sales per day (₦)</h2>${bars(salesSeries(), short)}
<h2>New buyers per day</h2>${bars(series("SELECT substr(created,1,10) d, COUNT(*) n FROM users WHERE role='buyer' AND created>=date('now','-13 day') GROUP BY d"))}
<div class="two"><div><h2>Top vendors by confirmed sales</h2>${hbars(top, n => naira(n))}</div><div><h2>Active listings by category</h2>${hbars(cats)}</div></div>`));
});


app.get('/admin/buyers', adm, (req, res) => {
  const link = req.session.link; req.session.link = null;
  const q = '%' + (req.query.q || '') + '%';
  const bs = db.prepare("SELECT u.*,(SELECT COUNT(*) FROM orders WHERE buyer_id=u.id) orders FROM users u WHERE u.role='buyer' AND (u.email LIKE ? OR COALESCE(u.name,'') LIKE ?) ORDER BY u.id DESC LIMIT 300").all(q, q);
  res.send(ap(req, 'Buyers', `${link ? `<div class="box"><b>Password reset link</b> (send to the buyer; single-use, valid 1 hour):<br><code>${esc(link)}</code></div>` : ''}<form class="filters"><input name="q" value="${esc(req.query.q)}" placeholder="Search name or email"><button class="btn blue">Search</button></form>` +
    tbl(['Name', 'Email', 'Joined', 'Verified', 'Orders', ''], bs.map(b => `<tr><td>${esc(b.name)}</td><td>${esc(b.email)}</td><td>${b.created.slice(0, 10)}</td><td>${b.verified ? 'Yes' : 'No'}</td><td>${b.orders}</td><td><form method="post" action="/admin/buyers/${b.id}/resetlink" class="row">${csrf(req)}<button class="btn line sm">Password reset link</button></form></td></tr>`))));
});
app.post('/admin/buyers/:id/resetlink', adm, (req, res) => {
  const u = db.prepare("SELECT * FROM users WHERE id=? AND role='buyer'").get(+req.params.id);
  if (u) { req.session.link = base(req) + '/reset/' + makeToken('reset', u.id, 1); audit(req.user.email, 'reset_link_issued', 'buyer #' + u.id); }
  res.redirect('/admin/buyers');
});

app.use((req, res) => res.status(404).send(page(req, 'Not found', '<main class="wrap"><h1>Page not found</h1><p><a href="/">Back to home</a></p></main>')));
app.use((err, req, res, next) => { console.error(err); res.status(500).send('Something went wrong. Please go back and try again.'); });
app.listen(process.env.PORT || 3000, () => console.log('IRS Marketplace running on port ' + (process.env.PORT || 3000)));
