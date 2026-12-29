"""从登录到列表、详情的隔离浏览器回归。需要已构建的 Vue、Playwright 和 Chromium。"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

from playwright.sync_api import Page, expect, sync_playwright

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from hornwork.web.server import APP_DIR  # noqa: E402
from tests.record_helpers import RecordWebCase, T0, seed_case, seed_posture  # noqa: E402


def login(page: Page, fixture: RecordWebCase, user: str, target: str) -> None:
    """填写隔离夹具的测试账号，经真实 Web 入口登录。"""
    base = f"http://127.0.0.1:{fixture.server.port}"
    page.route(
        "**/*",
        lambda route: (
            route.continue_() if route.request.url.startswith(base + "/") else route.abort()
        ),
    )
    page.goto(f"{base}/#{target}")
    page.get_by_placeholder("用户名").fill(user)
    page.get_by_placeholder("口令").fill(fixture.PASSWORD)
    page.locator(".login__submit").click()
    expect(page.locator("main")).to_be_visible()


def incidents(page: Page, fixture: RecordWebCase) -> None:
    """真实分页、返回、空态、错误与旧入口。"""
    seed_case(fixture.store)
    for i in range(21):
        fixture.store.insert_case(dict(case_id=f"S{i:02d}", title=f"历史工单 {i}", created_at=T0))
    login(page, fixture, "carol", "/incidents")
    expect(page.get_by_text("共 22 条")).to_be_visible()
    page.locator(".btn-next").click()
    expect(page.get_by_text("历史工单 0", exact=True)).to_be_visible()
    query = page.get_by_placeholder("搜索工单号或标题")
    query.fill("无此工单")
    query.press("Enter")
    expect(page.get_by_text("暂无符合条件的工单", exact=False)).to_be_visible()
    query.fill("合成规则")
    query.press("Enter")
    page.get_by_role("link", name="[合成规则] 工单").click()
    expect(page.get_by_text("告警精确引用原始事件", exact=True)).to_be_visible()
    expect(page.get_by_text("关联尚待人工核实")).to_be_visible()
    expect(page.locator(".el-timeline")).not_to_contain_text("A1")
    page.get_by_text("时间倒序", exact=True).click()
    page.get_by_text("← 事件列表").click()
    expect(query).to_have_value("合成规则")
    page.get_by_role("link", name="原工单页", exact=False).click()
    expect(page.get_by_text("新建工单", exact=True)).to_be_visible()
    page.get_by_role("button", name="安全事件", exact=True).click()
    expect(page.get_by_text("共 22 条")).to_be_visible()
    page.goto(f"http://127.0.0.1:{fixture.server.port}/#/incidents/detail?case_id=missing")
    expect(page.get_by_text("未找到该工单")).to_be_visible()
    fixture.store.insert_case(dict(case_id="missing", title="补录的合成工单"))
    page.get_by_text("重试", exact=True).click()
    expect(page.get_by_text("补录的合成工单")).to_be_visible()


def posture(page: Page, fixture: RecordWebCase) -> None:
    """从空台账进入有历史的资产，验证缺口、变化、明细和无数据状态。"""
    from tests.test_scan_report import add_asset

    login(page, fixture, "carol", "/posture")
    expect(page.get_by_text("资产台账未覆盖")).to_be_visible()
    seed_posture(fixture.store, fixture.cfg)
    for i in range(20):
        add_asset(fixture.store, f"X{i:02d}", f"198.51.100.{i + 1}", hostname=f"example-{i}")
    page.get_by_role("button", name="查询", exact=True).click()
    expect(page.get_by_text("共 22 条")).to_be_visible()
    page.locator(".btn-next").click()
    expect(page.get_by_role("link", name="example-19")).to_be_visible()
    query = page.get_by_placeholder("搜索编号、主机名或 IP")
    query.fill("node-a")
    query.press("Enter")
    page.get_by_role("link", name="node-a").click()
    expect(page.get_by_text("回归 1", exact=True)).to_be_visible()
    expect(page.get_by_text("核对变更单", exact=False).first).to_be_visible()
    expect(page.get_by_text("首次基线", exact=True)).to_be_visible()
    expect(page.get_by_text("扫描历史", exact=False)).to_be_visible()
    page.get_by_text("← 资产列表").click()
    expect(query).to_have_value("node-a")
    query.fill("node-b")
    query.press("Enter")
    page.get_by_role("link", name="node-b").click()
    expect(page.get_by_text("暂无扫描历史", exact=True)).to_be_visible()
    expect(page.get_by_text("扫描未覆盖", exact=False).first).to_be_visible()
    page.goto(f"http://127.0.0.1:{fixture.server.port}/#/posture/detail?asset_id=outside")
    expect(page.get_by_text("未在资产台账中找到该资产")).to_be_visible()


def main() -> None:
    """测试结束关闭回环服务并移除临时库。"""
    if not (APP_DIR / "index.html").exists():
        raise RuntimeError("需先构建 Vue 并将 dist 内容拷入 hornwork/web/static/app/")
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(
            executable_path=shutil.which("chromium"),
            headless=True,
            args=["--disable-background-networking"],
        )
        try:
            for scenario in (incidents, posture):
                fixture = RecordWebCase()
                fixture.setUp()
                page = browser.new_page(locale="zh-CN", viewport={"width": 1400, "height": 960})
                page.set_default_timeout(7000)
                errors = []
                page.on("pageerror", lambda error, errors=errors: errors.append(str(error)))
                try:
                    scenario(page, fixture)
                    if errors:
                        raise AssertionError(errors)
                    print(f"{scenario.__name__} 通过")
                finally:
                    page.close()
                    fixture.tearDown()
                    fixture.doCleanups()
        finally:
            browser.close()


if __name__ == "__main__":
    main()
