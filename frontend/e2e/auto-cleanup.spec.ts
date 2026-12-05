import { expect, test } from "@playwright/test";
import type { TunnelFields, TunnelStatus } from "../src/lib/api";

const authorization = "我确认此远端端口由本隧道独占，授权自动终止占用它的 SSH 会话";

test("requires explicit authorization before saving automatic cleanup", async ({ page }) => {
  let saved: TunnelFields | null = null;
  const initial = ((await (await page.request.get("/api/tunnels")).json()) as TunnelStatus[])[0];
  await page.route("**/api/tunnels/*", async (route) => {
    if (route.request().method() !== "PATCH") return route.continue();
    saved = route.request().postDataJSON() as TunnelFields;
    await route.fulfill({ json: { ...initial, tunnel: { ...initial.tunnel, ...saved } } });
  });
  await page.goto("/");
  await page.getByRole("button", { name: "设置" }).click();
  const dialog = page.getByRole("dialog");
  const toggle = dialog.getByRole("switch", { name: "自动清理端口冲突" });
  const save = dialog.getByRole("button", { name: "保存修改" });
  await expect(toggle).not.toBeChecked();
  await toggle.click();
  await expect(dialog.getByText(/每轮故障最多自动执行一次/)).toBeVisible();
  await expect(save).toBeDisabled();
  await dialog.getByRole("checkbox", { name: authorization }).check();
  await expect(save).toBeEnabled();
  await save.click();
  await expect(dialog).toBeHidden();
  expect(saved).toMatchObject({ auto_clean_conflict: true });
});

test("changing the remote port clears cleanup authorization", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "设置" }).click();
  const dialog = page.getByRole("dialog");
  const toggle = dialog.getByRole("switch", { name: "自动清理端口冲突" });
  const confirmation = dialog.getByRole("checkbox", { name: authorization });
  const save = dialog.getByRole("button", { name: "保存修改" });
  await toggle.click();
  await confirmation.check();
  await expect(save).toBeEnabled();
  await dialog.locator("input").nth(5).fill("18443");
  await expect(confirmation).not.toBeChecked();
  await expect(save).toBeDisabled();
  await toggle.click();
  await expect(save).toBeEnabled();
  await dialog.getByRole("switch", { name: "自动重连", exact: true }).click();
  await expect(toggle).toBeDisabled();
  await dialog.getByRole("button", { name: "取消" }).click();
});
