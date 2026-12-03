# 账号功能开发与验证记录

本文件记录当前工作与实际验证范围，未实际运行的项目如实标明边界。更新时间：2026-12-03。

## 环境边界

- 源码仅修改 `crossdesk-fork` 与 `crossdesk-server-fork`。
- 本机已安装 CrossDesk、生产 crossdesk-server 均未修改或启动测试。
- 用户授权清理的两个旧 instabox 已删除，创建专用 `crossdesk-accounts`，不注入个人 Vault 或 Secrets。
- instabox 内源码：`/data/home/crossdesk-server`、`/data/home/crossdesk-client`。
- 服务端构建：`/data/home/server-build`。真实 WSS 测试日志：`/data/home/account-e2e`。

## 已验证

- Debian 13 / OpenSSL 3.5 下完整服务端及 fixture 编译成功。
- 9 项 C++ 回归测试全部通过，包括新增账号生命周期/归属/会话/凭证测试及原有后台、认证、在线状态、信令、中继测试。
- 真实 TLS/WSS 集成测试通过（启用证书链及 IP 校验），覆盖签名设备登录、账号隔离、关联、真实 Join 转发、盗用与重放拒绝、解绑撤销、传统密码连接、改密、重启恢复、退出、日志不包含凭据。
- 完整 Slint UI 编译通过，包含新账号窗口。
- 客户端 AccountClient 状态测试、移动端 Ed25519 签名协议测试通过。
- Android Java 编译通过（Gradle `compileDebugJavaWithJavac`）。
- Android arm64 原生 `libcrossdesk_android.so` 与完整 debug APK 已构建成功；源码基线为 `0746305dff8ad8d804ce8edfa9c4a6eeae4a6b4e`，MiniRTC 为 `c5c085c0c3ebf792526839ffd97fd531145fefa9`。首轮来源信息失败已解决。
- Linux 桌面、CLI 与三个账号测试目标已完整 Xmake 编译链接成功。产物在 `/data/home/crossdesk-client/build/linux/x86_64/release/`。
- 使用完整构建的 AccountClient、移动签名和账号窗口测试均运行通过，实际 CLI `doctor --json` 正常。直接运行桌面相关二进制时需设置 `LD_LIBRARY_PATH=/data/home/crossdesk-client/build/linux/x86_64/release`。
- Android Activity 请求前缀加入随机 UUID 后，最新 APK 增量构建及 `apksigner verify` 通过。
- 账号窗口在 700×620 与 580×520 下渲染通过，登录、设备列表、冲突提示截图已人工检查，无文字及按钮遮挡。测试机图像位于 `/data/home/account-preview/images`。

账号远程关联的密码失败额度已改为复用既有设备认证额度，并检查管理员风控；修正后的 9 项回归及 WSS 集成测试再次全部通过，后者日志位于 `/data/home/account-e2e-limiter`。

### 2026-12-03 深化修复与最终验收

- **服务端并发与锁优化**：将 Argon2id 密码哈希与校验移出 `AccountService::mutex_`，并在 SQLite 事务内重新校验账号/会话/密码快照；新增多线程并发注册、并发绑定竞争、并发消费一次性凭证及 `cannot_connect_self` 单元测试。9 项 `ctest` 全部通过（含 `account_service_test`），最终真实 TLS/WSS 集成测试（`/data/home/account-e2e-final`）全项通过。
- **桌面端与存储健壮性修复**：
  - 修复未启用自建服务器时的作用域隔离、主机名小写归一化与 `sessions.json` 重复加载问题；损坏的 `sessions.json` 自动降级为空对象避免永久卡死。
  - 应用退出 `BeginShutdown()` 时正确隐藏账号窗口；区分成功提示（绿色）与错误提示（红色）。
  - 一次性 `cdat_` 连接凭证在建连成功或认证失败后立即清除，不保存为设备密码且不参与断线重连回放。
  - 修复主菜单“我的设备 / 账号”宽度截断、修复“关联本机”导致列表显示 `本机 · 本机` 重复标签，以及备注与解绑展开行互斥。
  - 增量构建 Linux `crossdesk` 及全部 3 个客户端测试目标（`account_client_test`、`account_device_login_test`、`account_window_test`）全部通过，最新设备列表渲染截图已人工核验（`/data/home/account-preview/final-images/account-devices.png`）。
- **Linux 双实机桌面端到端验收（Xvfb `:101` 被控端 + `:102` 控制端 + 真实 TLS/WSS `credential_server_fixture`）**：
  - 重启后自动从 `0600` 权限的 `sessions.json` 恢复登录并加载设备在线状态。
  - 实机点击关联本机、编辑设备备注（核对 SQLite 落库）、点击“连接”通过一次性 `cdat_` 凭证建立真实远控视频流（被控端显示 `被控中 · 1 台`）。
  - 远控会话活跃期间执行“解绑”：界面显示绿色提示“已解除关联，已建立的远控连接不受影响。”，设备从列表移除且远控窗口保持在线；解绑后继续通过控制端远控鼠标精准点击并关闭被控端 `Account E2E Input` 窗口，证实操控通路持续有效。
  - 修改账号密码：数据库 `account_sessions` 与本地 `sessions.json` 立即清空；使用新密码重新登录成功；退出登录后数据库会话与本地文件再次清空。
  - 传统访客连接回归：断开账号会话后通过主窗口对端 ID 发起连接，弹出空密码输入框（确认 `cdat_` 未被保存为设备密码），输入传统设备密码后成功拉起远控视频流。
  - 全日志敏感信息扫描（服务端与双客户端全部日志）：确认无任何账号密码、设备密码、会话 Token 或 `cdat_` 凭证泄露（`PASS_NO_SECRETS_IN_LOGS`）。
- **Android 架构拆分与验证**：
  - 抽取纯 Java 状态机 `AccountState.java` 供 `AccountPanel.java` 复用，修复空服务器作用域、补全错误码与提示配色、未就绪本机 ID 禁用“关联本机”、以及凭证下发前状态刷新。
  - 新增 `AccountStateTest.java`，在测试机 JVM 下直接执行通过（`PASS Android AccountState unit tests`）。
  - 完整构建 `:app:assembleDebug`、`:app:compileDebugAndroidTestJavaWithJavac`，并通过 `test/verify_apk.py`（arm64、16 KB 对齐、隐私政策与来源信息）与 `apksigner verify`。

后台构建记录：Linux 原任务 `b58fe0f9` 在缺失 Xorg 宏后无子进程但占有包锁，已明确终止，退出 143；补齐 `xutils-dev`、`libxss-dev`、`meson` 后的 `df8e262a` 进入应用编译，因 Slint 字符串显式转换错误退出 255，已修复。后续 `06967a3b` 日志显示桌面、CLI、测试目标全部 build ok。Android 原生首次 `79843d54` 退出 1（原生编译通过、来源信息生成失败）；补齐 Git 元数据后 `82bcbc82` 退出 0，APK 打包成功。不能因观察超时重新启动仍存活的构建。

## 已知平台验证边界（不以协议或单测替代）

- **Android 真机/模拟器 UI 运行**：当前测试机无 `/dev/kvm`（仅有 `ptp_kvm`）且 APK 为 arm64；已完成原生 `libcrossdesk_android.so` 编译、Debug APK + AndroidTest 编译、`verify_apk.py` / `apksigner` 校验、Ed25519 登录协议测试及 `AccountStateTest` JVM 单元测试，尚未在真实 Android 手机或 arm64 模拟器中点按 UI 运行。
- **Windows / macOS 原生二进制与 Windows 常驻服务实机运行**：已在隔离 Linux 环境完成代码审查、桌面状态机单测与 Linux 实机运行；Windows 常驻服务信令转发与 macOS/Windows 安装包需在对应平台或 CI workflow 中完成最终编译与实机冒烟。
- **其他客户端入口（iOS / Harmony / CLI / MCP）**：本阶段未接入账号 UI，保持原有功能不受影响。

Linux 双端运行时注意：程序单实例锁固定为 `/tmp/<application>-<euid>-<role>.lock`，仅换 XDG 路径不够。可在本测试 VM 中创建两个专用 Linux 用户，分别在 Xvfb `:101`/`:102` 运行，用各自 `XDG_CONFIG_HOME` 与 `XDG_CACHE_HOME`。配置文件为 `<XDG_CACHE_HOME>/CrossDesk/config.ini`，节为 `[Settings]`，启用 `enable_self_hosted=true`、`signal_server_host=127.0.0.1`、`signal_server_port=<fixture端口>`，禁用 autostart/daemon。使用实际 `credential_server_fixture` 在独立目录提供 TLS/WSS，客户端用 `SSL_CERT_FILE` 指向测试证书，不触碰生产服务。

## 重跑服务端测试

在安装 OpenSSL >=3.2、SQLite、spdlog、nlohmann-json、Asio、WebSocket++ 开发包的隔离 Linux 环境：

```sh
cmake -S tests -B build-tests -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build-tests -j 3
ctest --test-dir build-tests --output-on-failure
python3 tests/account_integration.py --binary build-tests/credential_server_fixture
```

Python 集成测试需要 `websockets >=15`、`cryptography` 与 `openssl` 命令。使用临时数据库及端口，不连接生产服务。
