# FlowGate 分流代理

KernelSU / Magisk 模块（SukiSU 等 KernelSU 分支同样可用）。Go 守护进程 + mihomo 内核，通过 iptables UID 匹配和 TPROXY/Redir 接管指定应用的流量，不占用系统 VPN 通道。也可以按网站域名分流：访问配置的域名时走代理，其余直连。

作者：AshJuly。支持 arm64。

- 模块 ID：`ashflow`
- 数据目录：`/data/adb/ashflow`
- 面板：管理器 WebUI，或浏览器打开 `http://127.0.0.1:8077`（需要面板令牌）

## 功能

- 按应用分流：勾选应用后，其 TCP/UDP 流量走代理节点；双开/工作资料的多用户 UID 一并处理。
- 按域名分流：基于 TLS SNI / HTTP Host 嗅探，配置 `github.com`、`x.com` 等域名时自动联动其下载与媒体域名，`api.github.com` 保持直连。
- 订阅：支持 Clash/Mihomo YAML、Base64 订阅和 ss/ssr/vmess/vless/trojan/hysteria2/tuic/anytls/socks5 节点链接；在线订阅每 24 小时自动更新，链接失效时可在订阅卡片上直接编辑更换。
- DNS：可选拦截已选应用的 53 端口请求，转发到本地解析，避免运营商污染。
- IPv6：探测内核 `ip6table_nat` 支持情况；不支持时阻断已选应用的 IPv6 并快速回退 IPv4，避免泄漏和长时间超时。
- 守护：监测网络切换并清理失效连接；内核异常时自动重启，重启失败则撤除规则恢复直连。
- 升级热切换：刷入新版时若旧版本在运行，直接切换到新守护进程，不用重启；模块「操作」按钮可一键重启服务。

## 端口

| 用途 | 地址 |
| --- | --- |
| 管理面板 | `8077`（令牌鉴权） |
| 本地混合代理 | `127.0.0.1:17890` |
| 透明代理入口 | TPROXY `17893` / Redir `17894` / 域名嗅探 `17895` |
| 本地 DNS | `127.0.0.1:1053` |
| mihomo 控制 API | `127.0.0.1:19090` |

## 更新记录

### v2.2.3

- 修复 WebUI 脚本语法错误导致界面卡在「正在读取代理状态」。

### v2.2.2

首个公开发布版本。

- 按应用 / 按网站域名两种分流模式，WebUI 管理。
- 订阅导入、编辑、每日自动更新与节点测速。
- DNS 拦截、IPv6 自适应、内核守护与失效连接清理。
- 升级热切换与「操作」按钮一键重启服务。

## 构建

```bash
go test ./...
python3 scripts/build_module.py   # 需要 assets/ 下有 mihomo、cacert.pem 等资产
```

构建脚本从 `assets/` 目录取 mihomo 二进制、CA 证书和许可证文件，交叉编译 linux/arm64 后打包到 `dist/`。
