import { expect, test } from "@playwright/test";

test("C-05 strips the authorization code from the address bar", async ({ page }) => {
  await page.goto("/harness/harness.html");
  const href = await page.evaluate(async () => {
    const harness = (window as Window & { vx: { stripCode: () => Promise<string> } }).vx;
    return harness.stripCode();
  });
  expect(href.includes("code=")).toBe(false);
  expect(href.includes("state=")).toBe(false);
});

test("C-62 keeps the DPoP key across a reload and does not export it", async ({ page }) => {
  await page.goto("/harness/harness.html?case=dpop");
  const body = page.locator("body");
  await expect(body).toHaveAttribute("data-match", "true");
  await expect(body).toHaveAttribute("data-hidden", "true");
});

test("C-50 a logout in one tab clears the other tab", async ({ browser }) => {
  const context = await browser.newContext();
  const first = await context.newPage();
  const second = await context.newPage();
  await first.goto("/harness/harness.html");
  await second.goto("/harness/harness.html");
  expect(await first.evaluate(() => (window as Window & { vx: { signIn: () => Promise<string> } }).vx.signIn())).toBe("authenticated");
  expect(await second.evaluate(() => (window as Window & { vx: { restore: () => Promise<string> } }).vx.restore())).toBe("authenticated");
  await first.evaluate(() => (window as Window & { vx: { logout: () => Promise<void> } }).vx.logout());
  await expect
    .poll(() => second.evaluate(() => (window as Window & { vx: { status: () => string } }).vx.status()))
    .toBe("anonymous");
  await context.close();
});
