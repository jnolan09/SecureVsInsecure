// Playwright tests for SecureVsInsecure
// Same 4 tests on both branches: secure should pass all 4
// Insecure should only pass T1 

const {test, expect} = require('@playwright/test');

// logs in through the real login form
async function login(page, name, password) {
    await page.goto('/login');
    await page.fill('#username', name);
    await page.fill('#password', password);
    await page.click('main button');
}

// T1: normal use - register a new user, log out and log back in
test('T1 register and log in', async ({page}) => {
    const name = 'student' + Date.now();
    await page.goto('/register');
    await page.fill('#username', name);
    await page.fill('#email', name + '@example.test');
    await page.fill('#password', 'testingpassword26');
    await page.click('main button');
    await expect(page.locator('.who')).toContainText(name);
    await page.getByText('Logout', {exact: true}).click();
    await login(page, name, 'testingpassword26');
    await expect(page.locator('.who')).toContainText(name);
});

// T2: SQL injection - admin'-- should not log anyone in
test('T2 reject SQL injection', async ({page}) => {
    await login(page, "admin' --", 'anything');
    await expect(page.locator('.who')).toHaveCount(0);
});

// T3: stored XSS - HTML in a comment should show as text, not run
test('T3 display comment as text', async ({page}) => {
    await login(page, 'alice', 'alicepassword26');
    await page.goto('/posts/1');
    await page.fill('#comment', '<b>hi</b>');
    await page.click('main button');
    await expect(page.locator('.comment').last()).toHaveText('<b>hi</b>');
});

// T4: CSRF - a comment sent without the hidden token should return 403
test('T4 reject missing CSRF token', async ({page}) => {
    await login(page, 'alice', 'alicepassword26');
    const response = await page.request.post('/posts/1/comments', {form: {body: 'test'}, maxRedirects: 0});
    expect(response.status()).toBe(403);
});
