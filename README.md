# SecureVsInsecure
Secure Application Programming project: insecure and secure versions

Guests can read and search posts, logged-in users can comment, admin can delete posts. The same app is built to compare insecure and secure code.

The `insecure` branch has deliberate vulnerabilities. Only run on own machine (localhost) with the test accounts below.

## Branches 
- `main` - README, licence and .gitignore 
- `insecure` - The app with SQL injection, reflected/stored/DOM XSS and sensitive data exposure
- `secure` - The same app with those fixed, with CSRF tokens, session management, security headers, logging and monitoring

## Setup
You need Node.js 22 or later and Git

```bash
git clone https://github.com/jnolan09/SecureVsInsecure.git
cd SecureVsInsecure
git checkout secure # or: git checkout insecure        
npm install
```

Secure branch only: copy `.env.example` to `.env` and set `SESSION_SECRET` to a long random value.

```bash
npm start
```

Open http://localhost:3000. The database (`securevsinsecure.db`) is created and filled with test data the first time the app starts. Delete to reset.

## Test accounts
| Username | Password | Role |
|-------|-----------------|-------|
| admin | adminpassword26 | admin |
| alice | alicepassword26 | user |

## Licence
MIT, see LICENSE
