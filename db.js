const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const db = new Database(process.env.DB_PATH || 'securevsinsecure.db');
db.pragma('foreign_keys = ON');
db.exec(`
    CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT, password_hash TEXT, role TEXT DEFAULT 'user', failed_attempts INTEGER DEFAULT 0, locked_until INTEGER);
    CREATE TABLE IF NOT EXISTS posts (id INTEGER PRIMARY KEY, title TEXT, body TEXT);
    CREATE TABLE IF NOT EXISTS comments (id INTEGER PRIMARY KEY, post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE, username TEXT, body TEXT);
    `);
if (!db.prepare('SELECT id FROM users LIMIT 1').get()) {
    // Fix 5: seed passwords stored as bcrypt hashes
    const addUser = db.prepare('INSERT INTO users (username, email, password_hash, role) VALUES (?,?,?,?)');
    addUser.run('admin', 'admin@example.test', bcrypt.hashSync('adminpassword26', 12), 'admin');
    addUser.run('alice', 'alice@example.test', bcrypt.hashSync('alicepassword26', 12), 'user');
    db.prepare('INSERT INTO posts (title, body) VALUES (?,?)').run('First post', 'Welcome to SecureVsInsecure.');
    db.prepare('INSERT INTO posts (title, body) VALUES (?,?)').run('Weekend plans', 'Endless work');
    db.prepare('INSERT INTO comments (post_id, username, body) VALUES (?,?,?)').run(1, 'alice', 'Hello');
}
module.exports = db;