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
    const posts = db.prepare('SELECT * FROM posts').all();
    res.render('home', {posts});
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

app.listen(process.env.PORT || 3000);