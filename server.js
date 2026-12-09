// INSECURE branch - deliberately vulnerable, local demo only, do not deploy
const express = require('express');
const session = require('express-session');
const db = require('./db');
const app = express();
const bcrypt = require('bcryptjs');
const { csrfSync } = require('csrf-sync');
const helmet = require('helmet');
const winston = require('winston');
const fs = require('fs');

// Fix: write security events to a log file
const logger = winston.createLogger({
    format: winston.format.combine(winston.format.timestamp(), winston.format.json()),
    transports: [new winston.transports.File({ filename: 'logs/security.log' })]
});

// Fix: the session secret comes from .env not the code
if (!process.env.SESSION_SECRET) throw new Error('Set SESSION_SECRET in .env');

app.set('view engine', 'ejs');
// Fix: security headers (allow plain HTTP on localhost)
app.use(helmet({ contentSecurityPolicy: { directives: { upgradeInsecureRequests: null } } }));
app.use(express.static('public'));
app.use(express.urlencoded({ extended: false }));
// Fix: secure session cookie
app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    rolling: true,
    cookie: { httpOnly: true, sameSite: 'strict', maxAge: 30 * 60 * 1000 }
}));

// Fix: CSRF protection (synchroniser token)
const { generateToken, csrfSynchronisedProtection } = csrfSync({ getTokenFromRequest: req => req.body?._csrf });
app.use(csrfSynchronisedProtection);

app.use((req, res, next) => {
    res.locals.user = req.session.user;
    res.locals.csrfToken = generateToken(req);
    next();
});

// Fix: new session id at login stops session fixation
function signIn(req, res, next, user) {
    req.session.regenerate(err => {
        if (err) return next(err);
        req.session.user = { id: user.id, username: user.username, role: user.role };
        res.redirect('/');
    });
}

app.get('/', (req, res) => {
    const q = String(req.query.q || '');
    const posts = q ? db.prepare('SELECT * FROM posts WHERE title LIKE ?').all('%' + q + '%') : db.prepare('SELECT * FROM posts').all();
    res.render('home', { posts, q });
});

app.get('/login', (req, res) => res.render('login', { error: null }));
app.post('/login', (req, res, next) => {
    const { username, password } = req.body;
    // Fix 1: parameterised query, so input cant change the SQL
    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    const fail = () => res.status(401).render('login', { error: 'Wrong username or password' });
    // Fix: block login while the account is locked
    if (!user || (user.locked_until && user.locked_until > Date.now())) {
        logger.warn('login_failure', { username });
        return fail();
    }
    // A lock that has expired resets the counter
    if (user.locked_until) {
        db.prepare('UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?').run(user.id);
        user.failed_attempts = 0;
    }
    // Fix 5: check password against the stored bcrypt hash 
    if (!bcrypt.compareSync(password, user.password_hash)) {
        const attempts = user.failed_attempts + 1;
        const until = attempts >= 5 ? Date.now() + 15 * 60 * 1000 : null; // lock 15 mins after 5 attempts
        db.prepare('UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?').run(attempts, until, user.id);
        logger.warn(until ? 'account_locked' : 'login_failure', { username });
        return fail();
    }
    db.prepare('UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?').run(user.id);
    logger.info('login_success', { username });
    signIn(req, res, next, user);
});

app.post('/logout', (req, res, next) => {
    logger.info('logout', { username: req.session.user?.username });
    req.session.destroy(err => { if (err) return next(err); res.clearCookie('connect.sid'); res.redirect('/'); });
});

app.get('/register', (req, res) => res.render('register', { error: null }));
app.post('/register', (req, res, next) => {
    const { username, email, password } = req.body;
    if (!username || !email || !password) return res.render('register', { error: 'Fill in all fields' });
    if (db.prepare('SELECT id FROM users WHERE username=?').get(username)) return res.render('register', { error: 'Username taken' });
    // Fix 5: store the bcrypt hash, never raw password
    db.prepare('INSERT INTO users (username, email, password_hash) VALUES (?,?,?)').run(username, email, bcrypt.hashSync(password, 12));
    const user = db.prepare('SELECT * FROM users WHERE username=?').get(username);
    signIn(req, res, next, user);
});

app.get('/posts/:id', (req, res) => {
    const post = db.prepare('SELECT * FROM posts WHERE id=?').get(req.params.id);
    if (!post) return res.sendStatus(404);
    const comments = db.prepare('SELECT * FROM comments WHERE post_id=? ORDER BY id').all(post.id);
    res.render('post', { post, comments });
});

app.post('/posts/:id/comments', (req, res) => {
    if (!req.session.user) return res.redirect('/login');
    db.prepare('INSERT INTO comments (post_id, username, body) VALUES (?,?,?)').run(req.params.id, req.session.user.username, req.body.body);
    res.redirect('/posts/' + req.params.id);
});

// Fix: check the admin role on the server
function adminOnly(req, res, next) {
    if (!req.session.user) return res.redirect('/login');
    if (req.session.user.role !== 'admin') {
        logger.warn('admin_denied', { username: req.session.user.username });
        return res.sendStatus(403);
    }
    next();
}
app.get('/admin', adminOnly, (req, res) => {
    // Fix 5: password_hash is not selected, so it never reaches the page
    const users = db.prepare('SELECT id, username, email, role FROM users').all();
    const posts = db.prepare('SELECT * FROM posts').all();
    // Fix: monitoring - show the admin the latest security log entries 
    let logLines = [];
    try {
        logLines = fs.readFileSync('logs/security.log', 'utf8').replace(/}\s*{/g, '}\n{').trim().split('\n').slice(-20).reverse();
    } catch (e) { }
    res.render('admin', { users, posts, logLines });
});

app.post('/admin/delete/:id', adminOnly, (req, res) => {
    db.prepare('DELETE FROM posts WHERE id=?').run(req.params.id);
    logger.info('admin_delete', { username: req.session.user.username, postId: req.params.id });
    res.redirect('/admin');
});

// Fix: generic message to the user, detail goes to the log
app.use((err, req, res, next) => {
    if (err.code === 'EBADCSRFTOKEN') {
        logger.warn('csrf_failure');
        return res.sendStatus(403);
    }
    logger.error('server_error', { message: err.message });
    res.status(500).send('Something went wrong');
});

app.listen(process.env.PORT || 3000, 'localhost');