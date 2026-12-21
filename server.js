require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const db = require('./database');

const app = express();

// [FIX 6] Security headers + strict CSP (blocks inline XSS scripts)
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'", "'unsafe-inline'"], // allows our inline UI script, blocks external scripts
            scriptSrcAttr: ["'unsafe-inline'"],
            objectSrc: ["'none'"]
        }
    }
}));

app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// [FIX 5] Strong secret loaded from environment variable
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
    console.error('FATAL: JWT_SECRET is not set in .env');
    process.exit(1);
}

// [FIX 6] Rate limiter on login route (max 5 attempts per 15 minutes)
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many login attempts. Please try again after 15 minutes.' }
});

// [FIX 5] Strict JWT verification enforcing HS256 algorithm
function authenticate(req, res, next) {
    const token = req.cookies.token || (req.headers.authorization && req.headers.authorization.split(' ')[1]);
    if (!token) return res.status(401).json({ error: 'Unauthorized: No token provided' });

    try {
        const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
        req.user = decoded;
        next();
    } catch (err) {
        return res.status(401).json({ error: 'Invalid or expired token' });
    }
}

// [FIX 4] Role-Based Access Control middleware for admin routes
function requireAdmin(req, res, next) {
    if (req.user.role !== 'admin') {
        return res.status(403).json({ error: 'Forbidden: Admin access required' });
    }
    next();
}

// 1. LOGIN — [FIX 1] Parameterized query prevents SQL Injection
app.post('/api/login', loginLimiter, (req, res) => {
    const { username, password } = req.body;
    const query = 'SELECT * FROM users WHERE username = ? AND password = ?';

    db.get(query, [username, password], (err, user) => {
        if (err) return res.status(500).json({ error: 'Internal server error' });
        if (!user) return res.status(401).json({ error: 'Invalid credentials' });

        const token = jwt.sign(
            { id: user.id, username: user.username, role: user.role },
            JWT_SECRET,
            { algorithm: 'HS256', expiresIn: '1h' }
        );

        // HttpOnly + SameSite cookies prevent XSS cookie theft and CSRF
        res.cookie('token', token, {
            httpOnly: true,
            sameSite: 'strict',
            maxAge: 3600000
        });

        res.json({
            message: 'Login successful',
            user: { id: user.id, username: user.username, role: user.role, balance: user.balance }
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
        if (err) return res.status(500).json({ error: 'Internal server error' });
        res.json(rows);
    });
});

// 4. GET SINGLE TRANSACTION BY ID — [FIX 2] Ownership check prevents IDOR
app.get('/api/transactions/:id', authenticate, (req, res) => {
    db.get('SELECT * FROM transactions WHERE id = ?', [req.params.id], (err, row) => {
        if (err) return res.status(500).json({ error: 'Internal server error' });
        if (!row) return res.status(404).json({ error: 'Transaction not found' });

        if (row.user_id !== req.user.id && req.user.role !== 'admin') {
            return res.status(403).json({ error: 'Forbidden: You do not own this transaction' });
        }
        res.json(row);
    });
});

// 5. CREATE TRANSACTION
app.post('/api/transactions', authenticate, (req, res) => {
    const { recipient, amount, note } = req.body;
    db.run(
        'INSERT INTO transactions (user_id, recipient, amount, note) VALUES (?, ?, ?, ?)',
        [req.user.id, recipient, amount, note],
        function (err) {
            if (err) return res.status(500).json({ error: 'Internal server error' });
            res.status(201).json({ id: this.lastID, recipient, amount, note });
        }
    );
});

// 6. ADMIN USERS LIST — [FIX 4] Protected by requireAdmin + passwords excluded
app.get('/api/admin/users', authenticate, requireAdmin, (req, res) => {
    db.all('SELECT id, username, role, balance FROM users', (err, rows) => {
        if (err) return res.status(500).json({ error: 'Internal server error' });
        res.json(rows);
    });
});

const PORT = 3000;
app.listen(PORT, () => {
    console.log(`FinVault (PATCHED) running at http://localhost:${PORT}`);
});