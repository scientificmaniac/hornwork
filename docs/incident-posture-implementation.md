# 业务记录实现与阶段验收

设计见 [业务架构调研](incident-posture-business-architecture.md)，接口见
[契约](CONTRACT.md) 和 [HTTP 说明](interfaces.md)。以 `2cd3ab8` 为基线。
设计稿提及的前端布局和 POST 路由查表修正均已在该提交中。保持旧导航、旧工单、
自动建单、数据保留策略及所有执行链路不变。不实现 Lite。

## 隔离验证

使用临时 SQLite、合成账号与数据、回环 WebServer，拦截执行器和子进程。
未启动 daemon，未运行包含真实采集、扫描、加固、取证、响应或靶场动作的全量套件。
前端在 `frontend/` 执行 `npm run verify`，把构建目录内容复制到
`hornwork/web/static/app/`，再从仓库根目录执行以下回归。浏览器脚本的可选测试依赖见
[前端说明](../frontend/README.md)。

```bash
python -m compileall -q hornwork
ruff check hornwork tests
python -m unittest tests.test_core tests.test_auth tests.test_console_access \
  tests.test_cli_layout tests.test_intel_respond.TestCaseManager tests.test_web_layout \
  tests.test_verify_web.WebServerTestCase tests.test_scan_report \
  tests.test_scan_regressions.EmptyDatabaseReadTest tests.test_cvss tests.test_vuln_model
python -m unittest tests.test_incident_read
python frontend/tests/e2e/records_e2e.py
```

临时目录要独立于测试自行清理的 `tests/_tmp`。基线在构建前跳过 1 项静态托管测试，
构建后补跑通过。隔离后端基线共 215 项，前端 56 项，未发现基线业务失败。
各阶段均检查既有 44 条路由配置、核心库和含扫描、认证、漏洞档案表的临时库。
性能为本次云端单机观测，不能视作生产服务承诺。

## M1 · 安全事件只读视图

- 工单是唯一主记录。设计用例 I-1 的“同键即可确认工单”与关联规则冲突，
  采用保守口径。精确事件引用只在候选卡片上展示，不能据此确认工单。
  同名规则限定完整名称、时间窗和数量，超窗可能遗漏的记录显式提示。
- 历史处置仅显示本工单的动作号、动作、模式和结果码。旧表没有回滚详情和历史流转，
  不推测操作者、回滚状态或处理时间。未决的复发建单方式、证据延长保留留待另行确认。
- 新增 8 项后端、4 项前端单测。浏览器走登录、筛选、翻页、候选详情、返回列表、
  原工单页和缺失工单重试。新接口读取前后 `PRAGMA table_list` 和 `sqlite_schema` 一致。
- 合成 2 万条告警与 2 千条工单，三次查询中 20 条列表约 10–11 毫秒，
  200 条约 100–108 毫秒，单工单详情约 1–3 毫秒。SQL 使用原有去重键和时间索引。
- 回退可撤销本阶段的 Web、页面和聚合模块，数据库无须变更。
