const sqlite3 = require('sqlite3').verbose();
const db = new sqlite3.Database('./finvault.db');

db.serialize(() => {
    // 1. Users table (storing plaintext passwords intentionally for VAPT demo)
    db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE,
      password TEXT,
      role TEXT DEFAULT 'user',
      balance REAL DEFAULT 1000.00
    )
  `);

    // 2. Transactions table
    db.run(`
    CREATE TABLE IF NOT EXISTS transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      recipient TEXT,
      amount REAL,
      note TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

    // 3. Seed sample users (1 normal user, 1 victim user, 1 admin)
    db.run(`INSERT OR IGNORE INTO users (id, username, password, role, balance) VALUES
    (1, 'alice', 'alice123', 'user', 2500.00),
    (2, 'bob', 'bob123', 'user', 5400.00),
    (3, 'admin', 'SuperSecretAdmin99!', 'admin', 99999.00)
  `);

    // 4. Seed sample transactions (IDs 101, 102, 103 for easy IDOR testing)
    db.run(`INSERT OR IGNORE INTO transactions (id, user_id, recipient, amount, note) VALUES
    (101, 1, 'Amazon India', 120.50, 'Headphones order'),
    (102, 2, 'HDFC Credit Card', 1500.00, 'Confidential salary transfer - Account #8841'),
    (103, 3, 'Server Hosting', 450.00, 'Internal FinVault AWS bill')
  `);
});

console.log('FinVault database initialized and seeded.');
module.exports = db;