const {defineConfig} = require('@playwright/test');
module.exports = defineConfig({
    workers: 1,
    use: { baseURL: 'http://localhost:3100'},
    webServer: {
        command: 'node server.js',
        url: 'http://localhost:3100',
        env: {PORT:'3100', DB_PATH: 'test.db', SESSION_SECRET: 'local-test-secret-not-for-production'}
    }
});