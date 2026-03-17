# API 参考：使用 Nikto 执行 Web 应用程序扫描

## Nikto CLI 选项

| 标志 | 描述 |
|------|------|
| `-h <host>` | 目标主机名或 IP |
| `-port <ports>` | 目标端口（逗号分隔） |
| `-ssl` | 强制 SSL/TLS 连接 |
| `-Format xml\|json\|csv\|htm` | 输出格式 |
| `-output <file>` | 将结果保存到文件 |
| `-Tuning <options>` | 扫描调优类别 |
| `-Plugins <list>` | 要运行的特定插件 |
| `-maxtime <seconds>s` | 最大扫描持续时间 |
| `-nointeractive` | 禁用交互式提示 |
| `-useproxy <url>` | 使用 HTTP 代理 |
| `-id <user:pass>` | HTTP 基本认证凭据 |

## 调优类别

| 代码 | 类别 |
|------|------|
| 1 | 有趣的文件/日志中发现 |
| 2 | 错误配置/默认文件 |
| 3 | 信息泄露 |
| 4 | 注入（XSS/Script/HTML） |
| 5 | 远程文件获取 - Web 根目录内 |
| 6 | 拒绝服务 |
| 7 | 远程文件获取 - 服务器全局 |
| 8 | 命令执行/远程 Shell |
| 9 | SQL 注入 |
| 0 | 文件上传 |

## XML 输出结构

| 元素 | 描述 |
|------|------|
| `<niktoscan>` | 根元素 |
| `<scandetails>` | 扫描元数据 |
| `<item>` | 单条发现 |
| `<item id="..." osvdbid="...">` | 带 OSVDB 引用的发现 |
| `<uri>` | 受影响的 URI 路径 |
| `<description>` | 发现描述 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `subprocess` | 标准库 | 执行 Nikto CLI |
| `xml.etree.ElementTree` | 标准库 | 解析 Nikto XML 输出 |
| `json` | 标准库 | 报告生成 |

## 参考资料

- Nikto GitHub: https://github.com/sullo/nikto
- Nikto Documentation: https://cirt.net/Nikto2
- OSVDB (archived): https://vulndb.cyberriskanalytics.com/
