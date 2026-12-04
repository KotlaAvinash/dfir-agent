import { expect, test, type Page } from "@playwright/test";

const phaseBar = (page: Page) => page.getByLabel("Phase bar");
const workspace = (page: Page) => page.getByRole("navigation", { name: "Workspace" });
const drawer = (page: Page) => page.getByRole("complementary", { name: "Details" });

test.beforeEach(async ({ page }) => {
  await page.goto("/");
  await expect(phaseBar(page)).toBeVisible();
});

test("opens phase 3, a tool drawer, and keeps it open while live records arrive", async ({ page }) => {
  await phaseBar(page).getByRole("button", { name: /examination/i }).click();
  const table = page.getByRole("table", { name: "Tool runs" });
  await expect(table).toBeVisible();

  await table.getByRole("row").nth(1).click();
  await expect(drawer(page)).toBeVisible();
  const title = await drawer(page).getByRole("heading", { level: 2 }).innerText();

  // the mock replays the rest of the case over SSE; the drawer must survive it
  await page.waitForTimeout(3000);
  await expect(drawer(page)).toBeVisible();
  await expect(drawer(page).getByRole("heading", { level: 2 })).toHaveText(title);

  await drawer(page).getByRole("button", { name: "Close details" }).click();
  await expect(drawer(page)).toHaveCount(0);
});

test("opens a finding and shows the event rows it cites", async ({ page }) => {
  await workspace(page).getByRole("button", { name: /findings/i }).click();
  const table = page.getByRole("table", { name: "Findings" });
  await expect(table).toBeVisible();
  await table.getByRole("row").nth(1).click();
  await expect(drawer(page)).toBeVisible();
  const cited = drawer(page).getByRole("table", { name: "Cited events" });
  await expect(cited).toBeVisible();
  expect(await cited.getByRole("row").count()).toBeGreaterThan(1);
});

test("filters the activity log", async ({ page }) => {
  await workspace(page).getByRole("button", { name: /activity log/i }).click();
  const table = page.getByRole("table", { name: "Activity log" });
  await expect(table).toBeVisible();
  const all = await table.getByRole("row").count();
  expect(all).toBeGreaterThan(2);

  const filters = page.getByRole("form", { name: "Activity filters" });
  await filters.locator("select").first().selectOption("identification");
  await filters.getByRole("button", { name: "Apply filters" }).click();
  await expect.poll(async () => table.getByRole("row").count()).toBeLessThan(all);
  const cells = await table.getByRole("row").evaluateAll((rows) =>
    rows.slice(1).map((r) => r.querySelectorAll("td")[2]?.textContent ?? ""),
  );
  expect(cells.length).toBeGreaterThan(0);
  expect(new Set(cells)).toEqual(new Set(["identification"]));
});

test("a record opened in the drawer stays open across live updates", async ({ page }) => {
  await workspace(page).getByRole("button", { name: /activity log/i }).click();
  const table = page.getByRole("table", { name: "Activity log" });
  await expect(table).toBeVisible();
  await table.getByRole("row").nth(1).click();
  await expect(drawer(page)).toBeVisible();
  const title = await drawer(page).getByRole("heading", { level: 2 }).innerText();
  await page.waitForTimeout(3000);
  await expect(drawer(page).getByRole("heading", { level: 2 })).toHaveText(title);
});
