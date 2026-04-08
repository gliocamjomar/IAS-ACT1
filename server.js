const path = require('path');
const fs = require('fs');
const rateLimit = require('express-rate-limit');
const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const multer = require('multer');
const { exec } = require('child_process');
const axios = require('axios');
require('dotenv').config();
const csrf = require('csurf');

const app = express();
const port = 3000;

// FIX: Sinisigurado na tanging ang sariling website lang ang pwedeng kumuha ng data.
app.use(cors({ origin: 'http://localhost:3000' }));
app.use(cookieParser());
const csrfProtection = csrf({ cookie: true });

app.use(session({
    secret: process.env.SESSION_SECRET || 'insecure_default_secret',
    resave: false,
    saveUninitialized: true,
    cookie: {
        secure: false, 
        httpOnly: true // FIX: Pinipigilan ang hackers na nakawin ang session gamit ang scripts.
    }
}));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

const db = mysql.createPool({
    host: '127.0.0.1',
    user: 'root',
    password: '',
    database: 'infosec_activity'
});

const upload = multer({ 
    dest: 'public/uploads/',
    fileFilter: (req, file, cb) => {
        // FIX: Sinisigurado na mga litrato (images) lang ang pwedeng i-upload, hindi virus.
        if (file.mimetype.startsWith('image/')) {
            cb(null, true);
        } else {
            cb(new Error('Only image files are allowed!'), false);
        }
    }
});

// FIX: Pinipigilan ang "Brute Force" o paulit-ulit na hula sa password.
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, 
    max: 5, 
    message: "Masyadong maraming mali, subukan ulit mamaya."
});

app.post('/api/login', loginLimiter, (req, res) => {
    const { username, password } = req.body;
    const query = 'SELECT * FROM users WHERE username = ?'; // FIX: SQL Injection protection gamit ang "?"
    
    db.query(query, [username], async (err, results) => {
        if (err) return res.status(500).json({ error: 'Server error.' });

        if (results.length > 0) {
            const user = results[0];
            // FIX: Bcrypt compare para i-check ang password nang hindi nakikita ang totoong password.
            const match = await bcrypt.compare(password, user.password);
            
            if (match) {
                req.session.user = user;
                const { password: _pw, ...userWithoutPassword } = user; // FIX: Hindi isinasama ang password sa result.
                return res.json({ success: true, user: userWithoutPassword });
            }
        }
        res.status(401).json({ success: false, message: 'Maling login.' });
    });
});

app.get('/api/search', (req, res) => {
    const searchQuery = req.query.q || '';
    // FIX: Reflected XSS fix - Ginagawang plain text ang mga symbols (< >) para hindi maging virus.
    const safeSearchQuery = String(searchQuery).replace(/</g, "&lt;").replace(/>/g, "&gt;"); 
    
    const sql = 'SELECT username, bio FROM users WHERE username LIKE ?';
    db.query(sql, ['%' + String(searchQuery).replace(/'/g, '') + '%'], (err, results) => {
        if (err) return res.status(500).json({ error: 'Error.' });
        res.json({ query: safeSearchQuery, results });
    });
});

// FIX: CSRF Token provider para siguradong ang user ang gumagawa ng action, hindi hacker.
app.get('/api/csrf-token', csrfProtection, (req, res) => {
    res.json({ csrfToken: req.csrfToken() });
});

app.post('/api/messages', csrfProtection, (req, res) => {
    if (!req.session || !req.session.user) return res.status(401).json({ error: 'Login muna.' });

    const username = req.session.user.username;
    // FIX: Stored XSS fix - Nililinis ang message bago i-save sa database.
    const rawContent = req.body.content || '';
    const safeContent = rawContent.replace(/</g, "&lt;").replace(/>/g, "&gt;");
   
    const sql = 'INSERT INTO messages (username, content) VALUES (?, ?)';
    db.query(sql, [username, safeContent], (err, result) => {
        if (err) return res.status(500).json({ error: 'Error.' });
        res.json({ success: true });
    });
});

app.post('/api/profile/update', csrfProtection, (req, res) => { 
    if (!req.session.user) return res.status(401).json({ error: 'Unauthorized' });

    const userId = req.session.user.id; // FIX: IDOR fix - kinukuha ang ID sa session, hindi sa URL.
    const allowedBio = req.body.bio;

    const sql = 'UPDATE users SET bio = ? WHERE id = ?';
    db.query(sql, [allowedBio, userId], (err, result) => {
        if (err) return res.status(500).json({ error: 'Error.' });
        res.json({ success: true, message: 'Updated with CSRF protection!' });
    });
});

app.post('/api/network-ping', (req, res) => {
    const ip = req.body.ip;
    // FIX: Command Injection fix - Sinisigurado na IP address lang ang pwedeng i-type.
    if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
        return res.json({ success: false, output: 'Maling IP.' });
    }
    exec(`ping -n 1 ${ip}`, (error, stdout) => {
        res.json({ success: true, output: stdout });
    });
});

app.get('/api/download', (req, res) => {
    // FIX: Path Traversal fix - Pinipigilan na makapag-download ng files sa labas ng uploads folder.
    const safeFilename = path.basename(req.query.file);
    const filePath = path.join(__dirname, 'public/uploads', safeFilename);
    res.download(filePath);
});

app.get('/api/users', (req, res) => {
    // FIX: Sensitive Data Exposure fix - Hindi na isinasama ang "password" sa listahan ng users.
    db.query('SELECT id, username, bio FROM users', (err, results) => { 
        if (err) return res.status(500).json({ error: "Error" });
        res.json(results);
    });
});

app.post('/api/fetch-url', async (req, res) => {
    const targetUrl = req.body.url || ''; 
    // FIX: SSRF fix - Bina-block ang pag-access sa sariling server (localhost) mula sa labas.
    if (!targetUrl.startsWith('http') || targetUrl.includes('localhost') || targetUrl.includes('127.0.0.1')) { 
        return res.status(403).json({ error: 'Bawal i-access ang loob ng server.' }); 
    } 
    try {
        const response = await axios.get(targetUrl);
        res.send(response.data);
    } catch (error) {
        res.status(500).send('Error.'); 
    }
});

app.get('/api/redirect', (req, res) => {
    const targetUrl = req.query.url;
    // FIX: Unvalidated Redirect fix - Pinapayagan lang ang redirect kung sa loob lang din ng website.
    if (targetUrl && targetUrl.startsWith('/')) {
        return res.redirect(targetUrl);
    }
    res.status(400).send("Bawal lumabas sa ibang site.");
});

app.listen(port, () => {
    console.log(`Secured App running on http://localhost:${port}`);
});