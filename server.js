const express = require('express');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const path = require('path');
const db = require('./database');

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// [VULN 5] Weak, hardcoded JWT secret (easy to crack/forge)
const JWT_SECRET = 'secret123';

// [VULN 6] No rate limiting (express-rate-limit) and no security headers (helmet)

// Auth middleware (decodes JWT without strict algorithm enforcement)
function authenticate(req, res, next) {
    const token = req.cookies.token || (req.headers.authorization && req.headers.authorization.split(' ')[1]);
    if (!token) return res.status(401).json({ error: 'Unauthorized: No token provided' });

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded;
        next();
    } catch (err) {
        return res.status(401).json({ error: 'Invalid token' });
    }
}

// 1. LOGIN — [VULN 1] SQL Injection via string concatenation
app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;

    db.get(query, (err, user) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!user) return res.status(401).json({ error: 'Invalid credentials' });

        const token = jwt.sign(
            { id: user.id, username: user.username, role: user.role },
            JWT_SECRET
        );

        // Cookie set without HttpOnly so XSS can steal document.cookie
        res.cookie('token', token);
        res.json({
            message: 'Login successful',
            user: { id: user.id, username: user.username, role: user.role, balance: user.balance },
            token
        });
    });
});

// 2. LOGOUT
app.post('/api/logout', (req, res) => {
    res.clearCookie('token');
    res.json({ message: 'Logged out' });
});

// 3. GET MY TRANSACTIONS
app.get('/api/transactions', authenticate, (req, res) => {
    db.all('SELECT * FROM transactions WHERE user_id = ?', [req.user.id], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows);
    });
});

// 4. GET SINGLE TRANSACTION BY ID — [VULN 2] IDOR (No ownership check)
app.get('/api/transactions/:id', authenticate, (req, res) => {
    db.get('SELECT * FROM transactions WHERE id = ?', [req.params.id], (err, row) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!row) return res.status(404).json({ error: 'Transaction not found' });
        res.json(row);
    });
});

// 5. CREATE TRANSACTION — [VULN 3] Stored XSS (Unsanitized `note` stored directly)
app.post('/api/transactions', authenticate, (req, res) => {
    const { recipient, amount, note } = req.body;
    db.run(
        'INSERT INTO transactions (user_id, recipient, amount, note) VALUES (?, ?, ?, ?)',
        [req.user.id, recipient, amount, note],
        function (err) {
            if (err) return res.status(500).json({ error: err.message });
            res.status(201).json({ id: this.lastID, recipient, amount, note });
        }
    );
});

// 6. ADMIN USERS LIST — [VULN 4] Broken Function Level Access Control (Missing role check)
app.get('/api/admin/users', authenticate, (req, res) => {
    db.all('SELECT id, username, password, role, balance FROM users', (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows);
    });
});

const PORT = 3000;
app.listen(PORT, () => {
    console.log(`FinVault (VULNERABLE) running at http://localhost:${PORT}`);
});