const express = require('express');
const helmet = require('helmet');
const { doubleCsrf } = require('csrf-csrf');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const argon2 = require('argon2');
const path = require('path');
const fs = require('fs');
const Database = require('better-sqlite3');
const { stringify } = require('csv-stringify/sync');

// nosemgrep: javascript.express.security.audit.express-check-csurf-middleware-usage.express-check-csurf-middleware-usage -- CSRF protection is implemented using csrf-csrf doubleCsrfProtection middleware, with generated tokens and automated security tests.
const app = express();
app.use(helmet());

if (!process.env.CSRF_SECRET || process.env.CSRF_SECRET.length < 32) {
  throw new Error('CSRF_SECRET must be configured and contain at least 32 characters.');
}

const {
  generateCsrfToken,
  doubleCsrfProtection
} = doubleCsrf({
  getSecret: () => process.env.CSRF_SECRET,

  getSessionIdentifier: (req) => {
  return req.cookies?.token || 'anonymous';
  },

  cookieName: 'csrf-token',

  cookieOptions: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    path: '/'
  },

  getCsrfTokenFromRequest: (req) =>
    req.body?._csrf || req.headers['x-csrf-token']
});

const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error(
    'JWT_SECRET must be configured and contain at least 32 characters.'
  );
}

const JWT_EXPIRY = '15m';

const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'expenses.db');

const db = new Database(DB_PATH);

function authenticateToken(req, res, next) {

  let token = req.cookies.token;

  if (!token) {
    const authHeader = req.headers['authorization'];
    token = authHeader && authHeader.split(' ')[1];
  }

  if (!token) {
    return res.status(401).json({
      error: 'Access token is required to continue.'
    })
  }

  try {
    const user = jwt.verify(token, JWT_SECRET,{
      algorithms: ['HS256']
    });

    req.user = user;

    next();

  } catch {
    return res.status(403).json({
      error: 'Invalid or expired token'
    });
  }
}

function requireRole(requiredRole) {
  return (req, res, next) => {
    if (!req.user || req.user.role !== requiredRole) {
      return res.status(403).json({ error: 'Insufficient permissions' });
    }
    next();
  };
}

function getAllClaims(userId) {
  return db.prepare('SELECT * FROM claims WHERE user_id = ?').all(userId);
}

function getClaimById(claimId, userId) {
  return db.prepare('SELECT * FROM claims WHERE id = ? AND user_id = ?').get(claimId, userId);
}

function createClaim(userId, merchant, amount, note) {
  const stmt = db.prepare('INSERT INTO claims (user_id, merchant, amount, note, status) VALUES (?, ?, ?, ?, ?)');
  return stmt.run(userId, merchant, amount, note, 'pending');
}

function updateClaimStatus(claimId, userId, status) {
  const stmt = db.prepare('UPDATE claims SET status = ? WHERE id = ? AND user_id = ?');
  return stmt.run(status, claimId, userId);
}

function getUserByUsername(username) {
  return db.prepare(
    'SELECT id, username, password, name, role FROM users WHERE username = ?'
  ).get(username);
}

function getPublicUserById(userId) {
  return db.prepare(
    'SELECT id, username, name, email, role FROM users WHERE id = ?'
  ).get(userId);
}

async function authenticateUser(username, password) {
  const user = getUserByUsername(username);

  if (!user) {
    return null;
  }
  const valid = await argon2.verify(user.password, password);
  return valid ? user : null;
}

function validateReceiptPath(receiptId) {
  const claimId = Number(receiptId);

  if (!Number.isSafeInteger(claimId) || claimId <= 0) {
    return null;
  }

  const receiptsDirectory = path.resolve(__dirname, 'receipts');


  const receiptPath = path.resolve(
  receiptsDirectory,
  // nosemgrep: javascript.lang.security.audit.path-traversal.path-join-resolve-traversal.path-join-resolve-traversal -- claimId is validated and the resolved path is checked against the receipts directory
  `claim-${claimId}.txt`
  );

  const relativePath = path.relative(receiptsDirectory, receiptPath);

  if (
    relativePath.startsWith('..') ||
    path.isAbsolute(relativePath)
  ) {
    return null;
  }

  if (!fs.existsSync(receiptPath)) {
    return null;
  }

  return receiptPath;
}

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());
app.use(doubleCsrfProtection);

function currentUser(req) {
  const token = req.cookies?.token;
  if (!token) {
    return null;
  }

  try {
    return jwt.verify(token, JWT_SECRET, {
      algorithms: ['HS256']
    });
  } catch {
    return null;
  }
}

app.get('/', (req, res) => {
  const user = currentUser(req);

  if (!user) {
    return res.redirect('/login');
  }

  const claims = getAllClaims(user.uid);
  const csrfToken = generateCsrfToken(req, res);

  res.render('index', {
    user,
    claims,
    csrfToken
  });
});

app.get('/login', (req, res) => {
  const user = currentUser(req);

  if (user) {
    return res.redirect('/');
  }

  const csrfToken = generateCsrfToken(req, res);

  res.render('login', {
    error: null,
    csrfToken
  });
});

app.post('/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password || username.trim() === '' || password.trim() === '') {
    return res.status(400).render('login', {
      error: 'Username and password are required',
      csrfToken: generateCsrfToken(req, res)
    });
  }

  const user = await authenticateUser(username, password);

  if (!user) {
    return res.status(401).render('login', {
      error: 'Invalid username or password',
      csrfToken: generateCsrfToken(req, res)
    });
  }

  const token = jwt.sign(
    { uid: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRY }
  );

  res.cookie('token', token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: 15 * 60 * 1000,
    path: '/',
  });

  res.redirect('/');
});

app.post('/logout', authenticateToken, (req, res) => {
  res.clearCookie('token', {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    path: '/'
  });

  res.redirect('/login');
});

app.get('/profile', authenticateToken, (req, res) => {
  const user = getUserByUsername(req.user.username);

  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }

  const claims = getAllClaims(user.id);

  res.render('profile', { user, claims });
});

app.post('/profile', authenticateToken, (req, res) => {
  const user = getUserByUsername(req.user.username);

  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }

  const updates = [];
  const values = [];

  if (req.body.name) {
    updates.push('name = ?');
    values.push(req.body.name);
  }
  if (req.body.email) {
    updates.push('email = ?');
    values.push(req.body.email);
  }

  if (updates.length > 0) {
    values.push(user.id);
    const stmt = db.prepare(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`);
    stmt.run(...values);
  }

  res.redirect('/profile');
});

  app.get('/claim/new', authenticateToken, (req, res) => {
  const csrfToken = generateCsrfToken(req, res);

  res.render('new-claim', {
    user: req.user,
    csrfToken
  });
});

  app.post('/claim', authenticateToken, (req, res) => {
    const { merchant, amount, note } = req.body;

    if (
    typeof merchant !== 'string' ||
    merchant.trim() === '' ||
    typeof note !== 'string' ||
    typeof amount !== 'string' && typeof amount !== 'number'
  ) {
    return res.status(400).json({ error: 'Invalid claim details' });
  }

  const parsedAmount = Number(amount);

  if (!Number.isFinite(parsedAmount) || parsedAmount <= 0) {
    return res.status(400).json({ error: 'Invalid amount' });
  }

  
  createClaim(req.user.uid, merchant, parsedAmount, note);

  res.redirect('/');
});

app.get('/claim/:id', authenticateToken, (req, res) => {
  const claimId = parseInt(req.params.id, 10);

  if (isNaN(claimId) || claimId <= 0) {
    return res.status(400).json({ error: 'Invalid claim ID' });
  }

  const claim = getClaimById(claimId, req.user.uid);

  if (!claim) {
    return res.status(404).json({ error: 'Claim not found' });
  }

  const csrfToken = generateCsrfToken(req, res);

  res.render('claim', {
    user: req.user,
    c: claim,
    csrfToken
  });
});

app.post(
  '/claim/:id/status',
  authenticateToken,
  requireRole('admin'),
  (req, res) => {

    const claimId = Number(req.params.id);
    const { status } = req.body;

    if (!Number.isInteger(claimId) || claimId <= 0) {
      return res.status(400).json({ error: 'Invalid claim ID' });
    }

    const validStatuses = ['approved', 'rejected'];

    if (!validStatuses.includes(status)) {
      return res.status(400).json({ error: 'Invalid status' });
    }

    const claim = db.prepare(
      'SELECT id FROM claims WHERE id = ?'
    ).get(claimId);

    if (!claim) {
      return res.status(404).json({ error: 'Claim not found' });
    }

    db.prepare(
      'UPDATE claims SET status = ? WHERE id = ?'
    ).run(status, claimId);

    res.redirect('/admin/claims');
  }
);

app.get('/admin/claims', authenticateToken, requireRole('admin'), (req, res) => {

  const claims = db.prepare(`
    SELECT
      claims.id,
      claims.user_id,
      claims.merchant,
      claims.amount,
      claims.status,
      claims.note,
      users.username,
      users.name
    FROM claims
    JOIN users ON claims.user_id = users.id
    ORDER BY claims.id ASC
  `).all();

  res.render('admin-claims', {
    claims,
    user: req.user,
    csrfToken: generateCsrfToken(req, res)
  });
});

app.get('/admin/users',
  authenticateToken,
  requireRole('admin'),
  (req, res) => {

    const users = db.prepare(
      'SELECT id, username, name, role FROM users'
    ).all();

    const csrfToken = generateCsrfToken(req, res);

    res.render('admin', {
      users,
      user: req.user,
      csrfToken
    });
  }
);

app.post('/admin/users', authenticateToken, requireRole('admin'), (req, res) => {
  const { username, name, role, password } = req.body;

  if (!username || !name || !role || !password) {
    return res.status(400).json({ error: 'All fields are required' });
  }

  argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: 19456,
    timeCost: 2,
    parallelism: 1
  }).then(hashedPassword => {
    const stmt = db.prepare(
      'INSERT INTO users (username, password, name, role) VALUES (?, ?, ?, ?)'
    );

    stmt.run(username, hashedPassword, name, role);
    res.redirect('/admin/users');
  }).catch(error => {
    console.error('Error creating user:', error);
    res.status(500).send('Unable to create user');
  });
});

app.get('/receipt/:id', authenticateToken, (req, res) => {

  const receiptId = Number(req.params.id);

  if (!Number.isSafeInteger(receiptId) || receiptId <= 0) {
    return res.status(400).json({
      error: 'Invalid receipt ID'
    });
  }

  const claim = db.prepare(
    'SELECT id FROM claims WHERE id = ? AND user_id = ?'
  ).get(receiptId, req.user.uid);

  if (!claim) {
    return res.status(404).json({
      error: 'Receipt not found'
    });
  }

  const receiptPath = validateReceiptPath(receiptId);

  if (!receiptPath) {
    return res.status(404).json({
      error: 'Receipt not found'
    });
  }

  res.sendFile(receiptPath, (error) => {
    if (error && !res.headersSent) {
      res.status(404).json({
        error: 'Receipt not found'
      });
    }
  });
});

app.get('/export', authenticateToken, (req, res) => {

  let claims;

  if (req.user.role === 'admin') {
    claims = db.prepare(`
      SELECT id, user_id, merchant, amount, note, status
      FROM claims
      ORDER BY id ASC
    `).all();
  } else {
    claims = db.prepare(`
      SELECT id, user_id, merchant, amount, note, status
      FROM claims
      WHERE user_id = ?
      ORDER BY id ASC
    `).all(req.user.uid);
  }

  const safeClaims = claims.map(claim => {
    const safeText = value => {
      const text = String(value ?? '');

      return /^[\s]*[=+\-@]/.test(text)
        ? "'" + text
        : text;
    };

    return {
      id: claim.id,
      user_id: claim.user_id,
      merchant: safeText(claim.merchant),
      amount: claim.amount,
      note: safeText(claim.note),
      status: safeText(claim.status)
    };
  });

  const csvContent = stringify(safeClaims, {
    header: true,
    columns: [
      'id',
      'user_id',
      'merchant',
      'amount',
      'note',
      'status'
    ]
  });

  const filename = `expenses-${Date.now()}.csv`;

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader(
    'Content-Disposition',
    `attachment; filename="${filename}"`
  );

  res.send(csvContent);
});


if (require.main === module) {
  app.listen(3000, '127.0.0.1', () => {
    console.log('Meridian Expenses (secure) on http://127.0.0.1:3000');
    console.log('JWT_SECRET should be set as environment variable in production');
  });
}

module.exports = app;