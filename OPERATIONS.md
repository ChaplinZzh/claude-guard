# 部署与核验

## 依赖与边界

- Claude 和 Firefox 安装在 /Applications。小火箭提供 127.0.0.1:1082 HTTP 代理，Guard 监听 127.0.0.1:18443。Guard 不替用户切换节点。
- LuLu 内容过滤应启用，关闭被动模式、全局阻断模式和全局 localhost 放行。检查 Claude、Claude Helper、ShipIt、Firefox 和 plugin-container 的默认阻断与仅至 Guard 端口的例外。确认运行转发器的 Python 能访问上游。解释器规则也可能影响其他使用同一解释器的脚本。构建脚本不会修改防火墙。
- LuLu 规则按可执行文件匹配，其他 Firefox 配置也可能受限。专用目录仅隔离浏览资料。规则格式、应用路径或签名变动后应重新测试。
- 启动需三轮核验和真实转发探测。Cloudflare trace 检查 JP 和 IPv4，ipify 分别检查 IPv4 和 IPv6。探测服务能看到代理出口。探测失败会影响可用性。
- 周期核验存在检测间隔。出口变化后可能先发生流量再被发现。Guard 无法固定服务商分配的 IP，也不能证明全系统 DNS、UDP 或所有应用均无旁路。临时签名不提供第三方发行身份保证。

## 没有本机基线时

先从独立可信记录确认预期的公网 IPv4 和 IPv6。缺少任一项就停止。以下命令只在本地计算摘要，不自动接受当前出口。IPv4 使用带换行的 ip= 文本，IPv6 使用 16 字节地址。不要提交摘要，尤其 IPv4 摘要可被枚举。

```sh
umask 077
mkdir -p .local
/usr/bin/python3 -IB -c '
from getpass import getpass
import hashlib, ipaddress
v4=ipaddress.IPv4Address(getpass("Approved IPv4: "))
v6=ipaddress.IPv6Address(getpass("Approved IPv6: "))
if not v4.is_global or not v6.is_global: raise SystemExit("Public addresses required")
with open(".local/baseline","x") as f:
    print(hashlib.sha256(("ip="+str(v4)+"\n").encode()).hexdigest(),hashlib.sha256(v6.packed).hexdigest(),file=f)
'
./build.sh
./test.sh
```

## 测试记录与后续验收

2026-12-14 在原 Mac 重新构建并通过 codesign 严格验证。status_test、deferred、timing、mail_test 和 test 均通过。覆盖模拟隧道关闭、超时、心跳中断、休眠、配置变化、Firefox 状态和资料检查。部分测试读取本机规则或检查 Mozilla 签名，不能直接视为独立机器上的端到端验证。

退出运行中的 Guard 和 Claude 后，可在配置完成的 Mac 手动执行以下联网检查。

```sh
"Claude Guard.app/Contents/MacOS/ClaudeGuard" --verify-only
/usr/bin/python3 -IB recovery.py
```

日常验收还需在「转发中」时确认 Gmail 刷新成功，暂停后确认新请求失败，再恢复并核验。此前连续采样记录中断，未完成 24 小时验收。可从仓库运行 `/usr/bin/python3 -IB watch24.py`，保持进程运行，检查上级目录 observe-* 中的 status.json、采样间隔和错误计数。采样无法替代连续抓包。日志、观测数据和浏览器资料均留在本机。
