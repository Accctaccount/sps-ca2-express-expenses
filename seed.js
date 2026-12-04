

const Database = require('better-sqlite3');
const argon2 = require('argon2');
const fs = require('fs');
const path = require('path');

const file = path.join(__dirname, 'expenses.db');

if (fs.existsSync(file)) {
  fs.unlinkSync(file);
}

const db = new Database(file);

db.exec(`CREATE TABLE users (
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

const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1
}

async function seed() {
  const users = [
    ['jdoe', 'password1', 'Jane Doe', 'jane.doe@meridian.com', 'staff'],
    ['rsmith', 'letmein', 'Rob Smith', 'rob.smith@meridian.com', 'staff'],
    ['achen', 'Summer2026', 'Ada Chen', 'ada.chen@meridian.com', 'finance'],
    ['admin', 'admin123', 'System Admin', 'admin@meridian.com', 'admin']
  ];

  console.log('Hashing passwords with Argon2id...');
  const hashedUsers = await Promise.all(
    users.map(async ([username, password, name, email, role]) => {
      const hashedPassword = await argon2.hash(
        password,
        ARGON2_OPTIONS
      );

      return {
        username,
        password: hashedPassword,
        name,
        email,
        role
      };
    })
  );

  const insertUserStmt = db.prepare('INSERT INTO users (username, password, name, email, role) VALUES (?, ?, ?, ?, ?)');
  hashedUsers.forEach(({ username, password, name, email, role }) => {
    insertUserStmt.run(username, password, name, email, role);
  });

  const claims = [
    [1, 'Dublin Coach', 24.50, 'Client visit - Meeting with Meridian client'],
    [1, 'Aer Lingus', 310.00, 'Conference travel - Tech Summit 2026'],
    [2, 'Tesco', 18.20, 'Team lunch - Weekly team meeting'],
    [3, 'Hotel Riu', 480.00, 'Offsite accommodation - Client workshop'],
    [4, 'Amazon', 129.99, 'Spare laptop charger - Replacement for damaged device']
  ];

  const insertClaimStmt = db.prepare('INSERT INTO claims (user_id, merchant, amount, note, status) VALUES (?, ?, ?, ?, ?)');
  claims.forEach(([userId, merchant, amount, note]) => {
    insertClaimStmt.run(userId, merchant, amount, note, 'pending');
  });

  const receiptsDir = path.join(__dirname, 'receipts');
  if (!fs.existsSync(receiptsDir)) {
    fs.mkdirSync(receiptsDir, { recursive: true });
  }

  for (let i = 1; i <= 5; i++) {
    const receiptPath = path.join(receiptsDir, `claim-${i}.txt`);
    fs.writeFileSync(receiptPath, `Meridian Expenses — receipt for claim ${i}\nSample data. Not a real receipt.\nDate: ${new Date().toISOString()}\nMerchant: ${claims[i-1][1]}\nAmount: €${claims[i-1][2]}\n`);
  }

  console.log('Database seeded successfully!');
  console.log('Users:');
  const allUsers = db.prepare('SELECT id, username, name, role FROM users').all();
  allUsers.forEach(u => {
    console.log(`  - ${u.username} (${u.name}, ${u.role})`);
  });

  console.log('\nClaims:');
  const allClaims = db.prepare('SELECT id, user_id, merchant, amount, status FROM claims').all();
  allClaims.forEach(c => {
    console.log(`  - Claim ${c.id}: ${c.merchant} (€${c.amount}) - ${c.status}`);
  });
}

seed()
  .then(() => {
    db.close();
    console.log('Database connection closed.');
  })
  .catch(error => {
    console.error('Error seeding database:', error);
    process.exit(1);
  });