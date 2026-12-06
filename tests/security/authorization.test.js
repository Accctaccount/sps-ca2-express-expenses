
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const testDir = fs.mkdtempSync(
  path.join(os.tmpdir(), 'meridian-security-')
);

const dbPath = path.join(testDir, 'test.db');

process.env.DB_PATH = dbPath;
process.env.JWT_SECRET ||= require('node:crypto')
  .randomBytes(32)
  .toString('hex');

let app;
let db;

const JWT_SECRET = process.env.JWT_SECRET;
process.env.CSRF_SECRET ||= require('node:crypto')
  .randomBytes(32)
  .toString('hex');
  
before(() => {
  db = new Database(dbPath);

  db.exec(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      name TEXT NOT NULL,
      email TEXT,
      role TEXT NOT NULL DEFAULT 'staff'
    );

    CREATE TABLE claims (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      merchant TEXT NOT NULL,
      amount REAL NOT NULL,
      note TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      FOREIGN KEY (user_id) REFERENCES users(id)
    );
  `);

  db.prepare(`
    INSERT INTO users (id, username, password, name, role)
    VALUES (?, ?, ?, ?, ?)
  `).run(1, 'jdoe', 'test-hash', 'Jane Doe', 'staff');

  db.prepare(`
    INSERT INTO users (id, username, password, name, role)
    VALUES (?, ?, ?, ?, ?)
  `).run(2, 'rsmith', 'test-hash', 'Rob Smith', 'staff');

  db.prepare(`
    INSERT INTO claims (id, user_id, merchant, amount, note, status)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(1, 1, 'Dublin Coach', 24.50, 'Jane test claim', 'pending');

  db.prepare(`
    INSERT INTO claims (id, user_id, merchant, amount, note, status)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(3, 1, 'Aer Lingus', 310.00, 'Jane second test claim', 'pending');

  db.prepare(`
    INSERT INTO claims (id, user_id, merchant, amount, note, status)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(2, 2, 'Tesco', 18.20, 'Rob test claim', 'pending');

  db.close();

  app = require('../../server');
});

after(() => {
  fs.rmSync(testDir, { recursive: true, force: true });
});

function createToken(uid, username) {
  return jwt.sign(
    {
      uid,
      username,
      role: 'staff'
    },
    JWT_SECRET,
    {
      expiresIn: '5m',
      algorithm: 'HS256'
    }
  );
}

function createCsrfAgent() {
  return request.agent(app);
}

async function getCsrfToken(agent) {
  const response = await agent.get('/login');

  assert.equal(response.status, 200);

  const match = response.text.match(
    /name="_csrf"\s+value="([^"]+)"/
  );

  assert.ok(match, 'CSRF token should be present in login form');

  return match[1];
}

test('IDOR: user can access their own claim', async () => {
  const token = createToken(1, 'jdoe');

  const response = await request(app)
    .get('/claim/1')
    .set('Authorization', `Bearer ${token}`);

  assert.equal(response.status, 200);
});

test('IDOR: user cannot access another user claim', async () => {
  const token = createToken(2, 'rsmith');

  const response = await request(app)
    .get('/claim/1')
    .set('Authorization', `Bearer ${token}`);

  assert.equal(response.status, 404);
});

test('IDOR: unauthenticated access is denied', async () => {
  const response = await request(app)
    .get('/claim/1');

  assert.equal(response.status, 401);
});


test('EXPORT: user can export their own claims', async () => {
  const token = createToken(1, 'jdoe');

  const response = await request(app)
    .get('/export')
    .set('Authorization', `Bearer ${token}`);

  assert.equal(response.status, 200);
  assert.match(response.headers['content-type'], /text\/csv/);
  assert.match(response.text, /Dublin Coach/);
  assert.match(response.text, /Aer Lingus/);
  assert.doesNotMatch(response.text, /Tesco/);
});

test('EXPORT: user cannot export another users claims', async () => {
  const token = createToken(2, 'rsmith');

  const response = await request(app)
    .get('/export')
    .set('Authorization', `Bearer ${token}`);

  assert.equal(response.status, 200);
  assert.match(response.headers['content-type'], /text\/csv/);
  assert.match(response.text, /Tesco/);
  assert.doesNotMatch(response.text, /Dublin Coach/);
  assert.doesNotMatch(response.text, /Aer Lingus/);
});

test('EXPORT: administrator can export all claims', async () => {
  const token = jwt.sign(
    {
      uid: 3,
      username: 'admin',
      role: 'admin'
    },
    JWT_SECRET,
    { expiresIn: '5m', algorithm: 'HS256' }
  );

  const response = await request(app)
    .get('/export')
    .set('Authorization', `Bearer ${token}`);

  assert.equal(response.status, 200);
  assert.match(response.text, /Dublin Coach/);
  assert.match(response.text, /Tesco/);
});

test('EXPORT: unauthenticated access is denied', async () => {
  const response = await request(app)
    .get('/export');

  assert.equal(response.status, 401);
});

test('CSRF: POST without token is rejected', async () => {
  const agent = createCsrfAgent();

  const response = await agent
    .post('/login')
    .type('form')
    .send({
      username: 'invalid',
      password: 'invalid'
    });

  assert.equal(response.status, 403);
});

test('CSRF: POST with invalid token is rejected', async () => {
  const agent = createCsrfAgent();

  await getCsrfToken(agent);

  const response = await agent
    .post('/login')
    .type('form')
    .send({
      username: 'invalid',
      password: 'invalid',
      _csrf: 'invalid-csrf-token'
    });

  assert.equal(response.status, 403);
});

test('CSRF: valid token allows request to reach authentication', async () => {
  const agent = createCsrfAgent();

  const csrfToken = await getCsrfToken(agent);

  const response = await agent
    .post('/login')
    .type('form')
    .send({
      username: 'invalid',
      password: 'invalid',
      _csrf: csrfToken
    });

  assert.equal(response.status, 401);
  assert.match(response.text, /Invalid username or password/);
});

test('RECEIPT: invalid receipt IDs are rejected', async () => {
  const token = createToken(1, 'jdoe');

  const invalidIds = [
    '../etc/passwd',
    '../../server.js',
    '-1',
    '0',
    'abc'
  ];

  for (const id of invalidIds) {
    const response = await request(app)
      .get(`/receipt/${encodeURIComponent(id)}`)
      .set('Authorization', `Bearer ${token}`);

    assert.equal(response.status, 400);
  }
});

test('RBAC: staff cannot access admin claims', async () => {
  const token = createToken(1, 'jdoe');

  const response = await request(app)
    .get('/admin/claims')
    .set('Authorization', `Bearer ${token}`);

  assert.equal(response.status, 403);
});