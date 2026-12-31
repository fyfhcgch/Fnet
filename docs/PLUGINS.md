# 插件与外部工具

Fnet 的「工具」菜单由 `fnet-web` 驱动：内置工具声明在
`rust/crates/fnet-web/src/lib.rs` 的 `BUILTIN_TOOLS`，用户添加的工具保存在**用户
配置**的 `[plugins] execute_cmd`（JSON，`name -> argv` 或命令字符串）里，不修改
仓库内文件。

> 配置文件位置遵循 `FNET_HOME` 约定（见 AGENTS.md / `fnet-core/src/paths.rs`）：
> 未设置时位于 XDG 用户配置目录，Windows 上为 `%APPDATA%\fnet`。

## 添加一个自己的工具

WebUI「工具」菜单 → 添加工具，或直接编辑配置：

```ini
[plugins]
execute_cmd = {"MD5sum": ["md5sum"], "协议统计": ["tshark", "-q", "-z", "io,phs"]}
```

键为工具名，值为参数数组（推荐，避免 shell 引号问题）；也接受命令字符串，
按空白与引号拆分。运行时通过 `PluginManager` 等价逻辑执行：`target`（当前流量包
路径，由后端传入）会追加到命令末尾，使用参数数组、无 shell；找不到命令时在 WebUI
给出明确提示，不影响其他功能。

## 内置工具

| key | 名称 | 类型 | 目标 |
| --- | --- | --- | --- |
| `cyberchef` | CyberChef | `url` | `https://gchq.github.io/CyberChef/` |
| `wireshark` | Wireshark | `tool` | `wireshark` |
| `foremost` | Foremost | `tool` | `foremost` |
| `pcapfix` | PcapFix | `tool` | `pcapfix` |
| `etl2pcapng` | ETL2PCAPNG | `tool` | `etl2pcapng` |
| `hashcat` | Hashcat | `tool` | `hashcat` |
| `john` | John the Ripper | `tool` | `john` |

- `kind: "tool"` 的条目经 `fnet-core` 的外部工具封装执行：参数数组、无 shell、
  可取消，找不到命令时返回明确提示。
- `kind: "url"` 的条目在浏览器中打开，例如把 CyberChef 指向内网部署：把
  `target` 换成你的部署地址即可。

## 最小可用示例

给「工具」菜单加一个“用 tshark 统计协议分层”的入口：

```ini
[plugins]
execute_cmd = {"协议统计": ["tshark", "-q", "-z", "io,phs"]}
```

注意 `target` 参数由运行时追加到命令末尾，因此用户工具应写成
“命令 + 固定参数”的形式，最后一个位置留给流量包路径。修改配置后可在 WebUI
「设置」中保存/重载，或重启 `fnet-rs`。
