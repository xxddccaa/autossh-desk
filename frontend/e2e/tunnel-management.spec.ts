import { expect, test, type Page } from "@playwright/test";
import type { TunnelStatus } from "../src/lib/api";

async function mockTunnels(page: Page, managed = false) {
  const response = await page.request.get("/api/tunnels");
  const [example] = (await response.json()) as TunnelStatus[];
  let statuses = ["隧道甲", "隧道乙", "隧道丙"].map((name, index): TunnelStatus => {
    const id = `fixture-tunnel-${index}`;
    return {
      tunnel: { ...example.tunnel, id, name, remote_port: 15432 + index },
      runtime: { ...example.runtime, tunnel_id: id, managed, state: managed ? "connected" : "stopped" },
    };
  });
  await page.routeWebSocket("**/api/ws", (socket) => socket.close());
  await page.route("**/api/tunnels", (route) => route.fulfill({ json: statuses }));
  await page.route("**/api/tunnels/*/logs", (route) => route.fulfill({ body: "" }));
  const deleted: string[] = [];
  await page.route(/\/api\/tunnels\/fixture-tunnel-\d+$/, (route) => {
    const id = route.request().url().split("/").at(-1)!;
    if (route.request().method() === "PATCH") {
      const { name } = route.request().postDataJSON() as { name: string };
      expect(route.request().postDataJSON()).toEqual({ name });
      statuses = statuses.map((item) => item.tunnel.id === id ? { ...item, tunnel: { ...item.tunnel, name } } : item);
      return route.fulfill({ json: statuses.find((item) => item.tunnel.id === id) });
    }
    expect(route.request().method()).toBe("DELETE");
    deleted.push(id);
    statuses = statuses.filter((item) => item.tunnel.id !== id);
    return route.fulfill({ status: 204 });
  });
  let conflict = false;
  await page.route("**/api/tunnels/order", (route) => {
    if (conflict) {
      statuses = statuses.slice(1);
      return route.fulfill({ status: 409, json: { detail: "隧道列表已变化，请重新排序" } });
    }
    const { ids } = route.request().postDataJSON() as { ids: string[] };
    expect(route.request().method()).toBe("PUT");
    statuses = ids.map((id) => statuses.find((item) => item.tunnel.id === id)!);
    return route.fulfill({ json: statuses });
  });
  return { deleted, forceConflict: () => { conflict = true; } };
}

test("tunnel links open directly and follow browser history", async ({ page }) => {
  await mockTunnels(page);
  await page.goto("/#/tunnels/fixture-tunnel-1");
  const selected = page.locator('aside a[aria-current="page"]');
  await expect(selected).toContainText("隧道乙");
  await page.getByRole("link", { name: /隧道丙/ }).click();
  await expect(page).toHaveURL(/#\/tunnels\/fixture-tunnel-2$/);
  await page.goBack();
  await expect(selected).toContainText("隧道乙");
  await page.goForward();
  await expect(selected).toContainText("隧道丙");
  await page.reload();
  await expect(selected).toContainText("隧道丙");
  await page.goto("/");
  await expect(page).toHaveURL(/#\/tunnels\/fixture-tunnel-2$/);
  await page.goto("/#/tunnels/no-such-tunnel");
  await expect(page.getByText("隧道不存在或已删除", { exact: true })).toBeVisible();
});

test("confirms deletion and selects a neighbor or the empty list", async ({ page }) => {
  const { deleted } = await mockTunnels(page);
  await page.goto("/#/tunnels/fixture-tunnel-1");
  const remove = page.getByRole("button", { name: "删除", exact: true });
  const dialog = page.getByRole("dialog");
  await expect(remove).toBeInViewport();
  await remove.click();
  await expect(dialog.getByText(/确认删除.*隧道乙/)).toBeVisible();
  await dialog.getByRole("button", { name: "取消" }).click();
  expect(deleted).toEqual([]);
  for (const next of ["#/tunnels/fixture-tunnel-2", "#/tunnels/fixture-tunnel-0", ""]) {
    await remove.click();
    await dialog.getByRole("button", { name: "删除配置" }).click();
    await expect(page).toHaveURL((url) => url.hash === next);
  }
  await expect(page.getByText("建立第一条反向隧道")).toBeVisible();
  expect(deleted).toEqual(["fixture-tunnel-1", "fixture-tunnel-2", "fixture-tunnel-0"]);
});

test("explains why a running managed tunnel cannot be deleted", async ({ page }) => {
  const { deleted } = await mockTunnels(page, true);
  await page.goto("/");
  await page.getByRole("button", { name: "删除", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText(/请先.*停止隧道/)).toBeVisible();
  await expect(dialog.getByRole("button", { name: "删除配置" })).toBeDisabled();
  expect(deleted).toEqual([]);
});

test("renames a connected tunnel without changing its detail link", async ({ page }) => {
  await mockTunnels(page, true);
  const url = "/#/tunnels/fixture-tunnel-1";
  await page.goto(url);
  await page.getByRole("button", { name: "重命名", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "重命名隧道" });
  const name = dialog.getByRole("textbox", { name: "隧道名称" });
  await expect(name).toHaveValue("隧道乙");
  await name.fill("   ");
  await expect(dialog.getByRole("button", { name: "保存名称" })).toBeDisabled();
  await name.fill("Example Gateway");
  await name.press("Enter");
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("link", { name: /Example Gateway/ })).toBeVisible();
  await expect(page).toHaveURL(url);
  await expect(page.getByText("由 AutoSSH Desk 管理")).toBeVisible();
  await page.reload();
  await expect(page.getByRole("link", { name: /Example Gateway/ })).toBeVisible();
});

test("saves keyboard and drag order, cancels a draft, and refreshes a stale list", async ({ page }) => {
  const { forceConflict } = await mockTunnels(page);
  await page.goto("/");
  const sidebar = page.locator("aside");
  const order = sidebar.getByRole("link");
  const edit = sidebar.getByRole("button", { name: "调整顺序" });
  const save = sidebar.getByRole("button", { name: "保存" });
  await edit.click();
  await sidebar.getByRole("button", { name: "上移 隧道乙" }).press("Space");
  await sidebar.getByLabel("拖动 隧道丙").dragTo(sidebar.getByRole("link", { name: /隧道乙/ }));
  await expect(order).toHaveText([/隧道丙/, /隧道乙/, /隧道甲/]);
  await save.click();
  await expect(edit).toBeVisible();
  await page.reload();
  await expect(order).toHaveText([/隧道丙/, /隧道乙/, /隧道甲/]);

  await edit.click();
  await sidebar.getByRole("button", { name: "下移 隧道丙" }).click();
  await sidebar.getByRole("button", { name: "取消" }).click();
  await expect(order).toHaveText([/隧道丙/, /隧道乙/, /隧道甲/]);

  await edit.click();
  await sidebar.getByRole("button", { name: "上移 隧道甲" }).click();
  forceConflict();
  await save.click();
  await expect(page.getByText("隧道列表已变化，请重新排序")).toBeVisible();
  await expect(order).toHaveText([/隧道乙/, /隧道甲/]);
  await expect(edit).toBeVisible();
});
