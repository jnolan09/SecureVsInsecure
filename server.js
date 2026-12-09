// INSECURE branch - deliberately vulnerable, local demo only, do not deploy
const express = require('express');
const session = require('express-session');
const db = require ('./db');
const app = express();

app.set('view engine', 'ejs');
app.use(express.static('public'));
app.use(express.urlencoded({extended:false}));
// Vulnerability 5: insecure session settings
app.use(session({secret: 'secret123', resave: false, saveUninitialized: true, cookie: {httpOnly:false}}));
app.use((req, res, next) => {res.locals.user = req.session.user; next();});

app.get('/', (req,res) => {
    const q = String(req.query.q || '');
    const posts = q ? db.prepare('SELECT * FROM posts WHERE title LIKE ?').all('%' + q + '%'):db.prepare('SELECT * FROM posts').all();
    res.render('home', {posts, q});
});

app.get('/login', (req, res) => res.render('login', {error:null}));
app.post('/login', (req, res, next) => {
    const {username, password} = req.body;
    // Vulnerability 1: login query uses raw input
    const user = db.prepare("SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'").get();
    if (!user) return res.render('login', {error: 'Wrong username or password'});
    req.session.user = user;
    res.redirect('/');
});

app.get('/logout', (req, res) => req.session.destroy(() => res.redirect('/')));

app.get('/register', (req, res) => res.render('register', {error:null}));
app.post('/register', (req, res, next) => {
    const {username, email, password} = req.body;
    if (!username || !email || !password) return res.render('register', {error: 'Fill in all fields'});
    if (db.prepare('SELECT id FROM users WHERE username=?').get(username)) return res.render('register', {error: 'Username taken'});
    db.prepare('INSERT INTO users (username, email, password) VALUES (?,?,?)').run(username, email, password);
    const user = db.prepare('SELECT * FROM users WHERE username=?').get(username);
    req.session.user = user;
    res.redirect('/');
});

app.get('/posts/:id', (req, res) => {
    const post = db.prepare('SELECT * FROM posts WHERE id=?').get(req.params.id);
    if (!post) return res.sendStatus(404);
    const comments = db.prepare('SELECT * FROM comments WHERE post_id=? ORDER BY id').all(post.id);
    res.render('post', {post, comments});
});
app.post('/posts/:id/comments', (req, res) => {
    if (!req.session.user) return res.redirect('/login');
    db.prepare('INSERT INTO comments (post_id, username, body) VALUES (?,?,?)').run(req.params.id, req.session.user.username, req.body.body);
    res.redirect('/posts/' + req.params.id);
});

 // Vulnerability 5: only checks if someone is logged in, not if they are an admin
 function adminOnly(req, res, next) {
    if (!req.session.user) return res.redirect('/login');
    next();
 }
 app.get('/admin', adminOnly, (req, res) => {
    const users = db.prepare('SELECT * FROM users').all();
    res.render('admin', {users, posts: db.prepare('SELECT * FROM posts').all()});
 });
app.post('/admin/delete/:id', adminOnly, (req, res) => {
    db.prepare('DELETE FROM posts WHERE id=?').run(req.params.id);
    res.redirect('/admin');
});

// Vulnerability 5: error details shown to the user
app.use((err, req, res, next) => res.status(500).send('<pre>' + err.stack + '</pre>'));


app.listen(process.env.PORT || 3000);