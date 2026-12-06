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

app.listen(process.env.PORT || 3000);