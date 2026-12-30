"""从登录到列表、详情的隔离浏览器回归。需要已构建的 Vue、Playwright 和 Chromium。"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

from playwright.sync_api import Page, expect, sync_playwright

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from hornwork.web import server  # noqa: E402
from tests.record_helpers import RecordWebCase, T0, seed_case, seed_posture  # noqa: E402


def login(
    page: Page, fixture: RecordWebCase, user: str, target: str, *, strong: bool = False
) -> None:
    """填写隔离夹具的测试账号，经真实 Web 入口登录。"""
    base = f"http://127.0.0.1:{fixture.server.port}"
    page.route(
        "**/*",
        lambda route: (
            route.continue_()
            if route.request.url.startswith(base + "/")
            else route.abort()
        ),
    )
    page.goto(f"{base}/#{target}")
    page.get_by_placeholder("用户名").fill(user)
    page.get_by_placeholder("口令").fill(fixture.PASSWORD)
    if strong:
        # 与合成账号注册时相同的数学测试向量，只驻留于测试进程。
        from tests.test_console_access import _vec

        page.locator('input[type="file"]').set_input_files(
            {
                "name": "fixture.json",
                "mimeType": "application/json",
                "buffer": json.dumps(_vec(0.3)).encode(),
            }
        )
        expect(page.get_by_text("已载入 fixture.json")).to_be_visible()
    page.locator(".login__submit").click()
    expect(page.locator("main")).to_be_visible()


def incidents(page: Page, fixture: RecordWebCase) -> None:
    """真实分页、返回、空态、错误与旧入口。"""
    seed_case(fixture.store)
    for i in range(21):
        fixture.store.insert_case(
            dict(case_id=f"S{i:02d}", title=f"历史工单 {i}", created_at=T0)
        )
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
    expect(page.get_by_role("button", name="确认关联")).to_have_count(0)
    expect(page.get_by_role("button", name="添加复查")).to_have_count(0)
    expect(page.locator(".el-timeline")).not_to_contain_text("A1")
    page.get_by_text("时间倒序", exact=True).click()
    page.get_by_text("← 事件列表").click()
    expect(query).to_have_value("合成规则")
    page.get_by_role("link", name="原工单页", exact=False).click()
    expect(page.get_by_text("新建工单", exact=True)).to_be_visible()
    page.get_by_role("button", name="安全事件", exact=True).click()
    expect(page.get_by_text("共 22 条")).to_be_visible()
    page.goto(
        f"http://127.0.0.1:{fixture.server.port}/#/incidents/detail?case_id=missing"
    )
    expect(page.get_by_text("未找到该工单")).to_be_visible()
    fixture.store.insert_case(dict(case_id="missing", title="补录的合成工单"))
    page.get_by_text("重试", exact=True).click()
    expect(page.get_by_text("补录的合成工单")).to_be_visible()


def submit_record(page: Page, reason: str) -> None:
    """提交当前人工记录对话框，确认非空输入校验与保存。"""
    dialog = page.get_by_role("dialog")
    button = dialog.get_by_role("button", name="确认提交")
    expect(button).to_be_disabled()
    dialog.locator("textarea").fill(reason)
    expect(button).to_be_enabled()
    button.click()
    expect(dialog).to_have_count(0)


def incident_writes(page: Page, fixture: RecordWebCase) -> None:
    """从 operator 强认证登录，核对人工决定、追加记录与重载后的持久化。"""
    seed_case(fixture.store)
    login(page, fixture, "bob", "/incidents/detail?case_id=C1", strong=True)

    def click(name: str) -> None:
        page.get_by_role("button", name=name, exact=True).click()

    click("拒绝关联")
    submit_record(page, "合成拒绝理由")
    expect(page.get_by_text("已拒绝 · 1")).to_be_visible()
    click("撤销拒绝")
    submit_record(page, "重新核查")
    click("确认关联")
    submit_record(page, "合成证据已核实")
    expect(page.get_by_text("已确认证据 · 1")).to_be_visible()
    expect(page.locator(".el-timeline")).to_contain_text("原始事件 E1")
    click("添加备注")
    submit_record(page, "合成工作记录")
    expect(page.locator(".el-timeline")).to_contain_text("合成工作记录")
    click("添加复查")
    submit_record(page, "合成复查意见")
    expect(page.locator(".reviews")).to_contain_text("合成复查意见")
    expect(page.locator(".reviews")).to_contain_text("bob")
    click("更新状态与结论")
    page.get_by_role("dialog").locator(".el-select").first.click()
    page.get_by_role("option", name="调查中").click()
    submit_record(page, "合成状态变更")
    expect(page.locator(".el-timeline")).to_contain_text("合成状态变更")
    page.reload()
    expect(page.locator(".el-timeline")).to_contain_text("合成状态变更")
    click("撤销关联")
    submit_record(page, "纠正合成关联")
    expect(page.get_by_text("待确认关联 · 1")).to_be_visible()
    expect(page.locator(".el-timeline")).not_to_contain_text("原始事件 E1")
    assert fixture.store.get_case("C1")["status"] == "investigating"
    assert fixture.store.query_one("SELECT count(*) AS n FROM review_record")["n"] == 1
    # 另一位复查人已改变状态时，旧窗口不能覆盖新决定，错误后保留输入。
    from hornwork.respond.case import CaseManager

    click("更新状态与结论")
    dialog = page.get_by_role("dialog")
    dialog.locator(".el-select").first.click()
    page.get_by_role("option", name="已关闭").click()
    dialog.locator("textarea").fill("合成冲突")
    assert CaseManager(fixture.store).update("C1", status="contained")
    dialog.get_by_role("button", name="确认提交").click()
    expect(dialog.get_by_text("工单状态或结论已被更新", exact=False)).to_be_visible()
    expect(dialog.locator("textarea")).to_have_value("合成冲突")
    assert fixture.store.get_case("C1")["status"] == "contained"


def limited_access(page: Page, fixture: RecordWebCase) -> None:
    """具备角色但强认证等级不足时给出说明，不提供提交入口。"""
    seed_case(fixture.store)
    login(page, fixture, "bob", "/incidents/detail?case_id=C1")
    expect(page.get_by_text("需使用 LOA3 强认证", exact=False)).to_be_visible()
    expect(page.get_by_role("button", name="确认关联")).to_have_count(0)
    expect(page.get_by_role("button", name="添加复查")).to_have_count(0)


def posture(page: Page, fixture: RecordWebCase) -> None:
    """从空台账进入有历史的资产，验证缺口、变化、明细和无数据状态。"""
    from tests.test_scan_report import add_asset

    login(page, fixture, "carol", "/posture")
    expect(page.get_by_text("资产台账未覆盖")).to_be_visible()
    seed_posture(fixture.store, fixture.cfg)
    for i in range(20):
        add_asset(
            fixture.store, f"X{i:02d}", f"198.51.100.{i + 1}", hostname=f"example-{i}"
        )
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
    expect(page.get_by_role("link", name="node-a")).to_be_visible()
    expect(page.get_by_role("button", name="查询", exact=True)).to_be_enabled()
    query.fill("node-b")
    query.press("Enter")
    page.get_by_role("link", name="node-b").click()
    expect(page.get_by_text("暂无扫描历史", exact=True)).to_be_visible()
    expect(page.get_by_text("扫描未覆盖", exact=False).first).to_be_visible()
    page.goto(
        f"http://127.0.0.1:{fixture.server.port}/#/posture/detail?asset_id=outside"
    )
    expect(page.get_by_text("未在资产台账中找到该资产")).to_be_visible()


def governance(page: Page, fixture: RecordWebCase) -> None:
    """从 Lite 工作台进入资产，创建快照、复查并撤销人工绑定。"""
    fixture.cfg["general"]["profile"] = "lite"
    seed_posture(fixture.store, fixture.cfg)
    login(page, fixture, "bob", "/overview", strong=True)
    expect(page.get_by_text("Lite · 仅展示已有扫描与加固记录")).to_be_visible()
    page.get_by_role("button", name="开放风险资产").click()
    page.get_by_role("link", name="node-a").click()
    page.get_by_role("button", name="重算并保存快照").click()
    expect(page.get_by_role("tab", name="态势快照 · 1")).to_be_visible()
    page.get_by_role("tab", name="人工复查").click()
    page.get_by_role("button", name="添加复查").click()
    submit_record(page, "合成复查记录")
    expect(page.get_by_text("合成复查记录", exact=True)).to_be_visible()
    page.get_by_role("tab", name="身份绑定").click()
    page.get_by_placeholder("新标识").fill("synthetic-alt")
    reason = page.get_by_placeholder("绑定或撤销原因")
    reason.fill("合成归属确认")
    page.get_by_role("button", name="确认绑定").click()
    expect(page.get_by_text("合成归属确认", exact=False)).to_be_visible()
    reason.fill("合成撤销")
    page.get_by_role("button", name="撤销", exact=True).click()
    expect(page.get_by_text("合成归属确认", exact=False)).to_have_count(0)
    page.reload()
    expect(page.get_by_role("tab", name="人工复查 · 1")).to_be_visible()


def main() -> None:
    """测试结束关闭回环服务并移除临时库。"""
    if (ROOT / "frontend/dist/index.html").exists():
        server.APP_DIR = ROOT / "frontend/dist"
    if not (server.APP_DIR / "index.html").exists():
        raise RuntimeError("需先构建 Vue 并将 dist 内容拷入 hornwork/web/static/app/")
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(
            executable_path=os.getenv("HORNWORK_TEST_BROWSER")
            or shutil.which("chromium"),
            headless=True,
            args=["--disable-background-networking"],
        )
        try:
            for scenario in (
                governance,
                incidents,
                posture,
                incident_writes,
                limited_access,
            ):
                fixture = RecordWebCase()
                fixture.setUp()
                page = browser.new_page(
                    locale="zh-CN", viewport={"width": 1400, "height": 960}
                )
                page.set_default_timeout(7000)
                errors = []
                page.on(
                    "pageerror", lambda error, errors=errors: errors.append(str(error))
                )
                page.on(
                    "console",
                    lambda msg, errors=errors: (
                        errors.append(msg.text)
                        if msg.type == "error" and "[hornwork]" in msg.text
                        else None
                    ),
                )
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
