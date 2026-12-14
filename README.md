# Claude Guard 2.8

给 macOS 上的 Claude Desktop 和专用 Firefox 使用的菜单栏工具。通过本机代理核验预设的日本出口，条件满足后才开放专用 HTTPS 转发。项目保存的是可重建源码，个人配置留在本机。

## 日常使用

1. 在小火箭中选定已核准的节点，关闭自动切换。双击 Claude Guard，等待「转发中」。
2. 需要 Gmail 收信或确认登录时，点「邮箱与验证」。日常 Google Chrome 继续独立使用。Firefox 专用资料目录为 `~/Library/Application Support/Claude-Guard-Firefox`。
3. 「已待命」时专用端口可能已关闭，即使 Firefox 窗口还在，Gmail 也会提示「代理服务器拒绝连接」。从 Guard 启动 Claude，看到「转发中」后回到原页面按 ⌘R。
4. 「已锁定」时先看面板原因和 `~/Library/Logs/ClaudeGuard/events.log`。检查上游代理、出口和 LuLu，恢复后重新核验。不要为了消除报错改成直连或自动覆盖基线。

## 从本机已知可信版本重建

需要 macOS、Xcode 命令行工具、Swift、系统路径下的 Python 3.9+、curl 和 lsof。先进入本仓库。以下路径假设原应用和仓库并排存放。

```sh
./build.sh "../Claude Guard.app/Contents/Resources/baseline"
./test.sh
```

构建在仓库内生成同名应用，使用本机临时签名，遇到已有构建会停止。原应用不会被替换。切换前完全退出旧版 Guard 和 Claude，避免两个实例争用端口。不要上传生成的应用，它包含本机基线。没有可信基线时参阅 [部署与核验](OPERATIONS.md)。

## 项目结构

| 文件 | 作用 |
| --- | --- |
| main.swift | 菜单栏、状态面板、休眠与网络变化通知、子进程心跳 |
| relay.py | 出口核验、LuLu 检查、HTTPS CONNECT 转发、Firefox 资料目录管理 |
| Info.plist、Guard.icns、build.sh | 应用元数据、图标与构建脚本 |
| test.sh | 五组本地回归测试 |
| recovery.py、watch24.py | 手动运行的联网恢复测试和连续采样 |

2.8 增加对仍在运行的专用 Firefox 的识别与聚焦。运行中的旧实例不会因磁盘文件更新而自动升级。历史版本和未经核实的运行记录未纳入此次快照。
