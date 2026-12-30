// The reviewer's decisions in midPoint's own console: its API has no call for them. Input, as JSON on standard input:
// {url, key, name, password, decisions: {"person/role": "Accept" | "Revoke"}}. ``key`` is
// the digest of the only public key that the browser accepts without a known authority. Needs Playwright with Chromium.
const { chromium } = require('playwright');

(async () => {
  const { url, key, name, password, decisions } = JSON.parse(require('fs').readFileSync(0, 'utf8'));
  const browser = await chromium.launch({ args: [`--ignore-certificate-errors-spki-list=${key}`] });
  try {
    const page = await browser.newPage();
    await page.goto(`${url}/login`);
    await page.fill('#username', name);
    await page.fill('#password', password);
    await page.keyboard.press('Enter');
    await page.waitForURL('**/home/**');
    await page.goto(`${url}/admin/certification/myActiveCampaigns`);
    await page.getByText('Show items').click();
    const done = [];
    for (const [item, decision] of Object.entries(decisions)) {
      const [person, role] = item.split('/');
      const row = page.locator('tbody tr').filter({ hasText: person }).filter({ hasText: role });
      await row.waitFor();
      await row.getByTitle(decision).click();
      await row.waitFor({ state: 'detached' }); // the list shows only what has no decision yet
      done.push(item);
    }
    console.log(JSON.stringify(done));
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(String(e).split('\n')[0]);
  process.exit(1);
});
