# API 参考：厚客户端渗透测试

## 分析工具

| 工具 | 用途 | 目标 |
|------|---------|--------|
| dnSpy | .NET 反编译与调试 | .NET Framework/Core 应用 |
| ILSpy | .NET 反编译（只读） | .NET 程序集 |
| JD-GUI / JADX | Java 反编译 | JAR/APK 文件 |
| Ghidra / IDA Pro | 原生二进制逆向工程 | C/C++ 可执行文件 |
| Procmon | 文件/注册表/网络活动监控 | 任意 Windows 应用 |
| Process Hacker | 进程检查、内存、DLL | 运行中进程 |
| Burp Suite | HTTP/HTTPS 流量拦截 | 客户端-服务器通信 |
| Echo Mirage | TCP/UDP 流量拦截 | 非 HTTP 协议 |
| Frida | 动态插桩 | 任意平台 |

## 静态分析目标

| 目标 | 搜索模式 | 风险 |
|--------|---------------|------|
| 硬编码凭据 | 字符串中的 `password`、`secret`、`apikey` | 严重 |
| 连接字符串 | `jdbc:`、`Server=`、`mongodb://` | 严重 |
| SQL 查询 | `SELECT`、`INSERT`、`UPDATE` | 中 |
| URL 和端点 | `http://`、`https://` | 信息 |
| 禁用 SSL 验证 | `ServerCertificateValidationCallback` | 高 |

## DLL 劫持检测

| 步骤 | 工具 | 操作 |
|------|------|--------|
| 1 | Procmon | 过滤：`Result = NAME NOT FOUND`，`路径以 .dll 结尾` |
| 2 | 检查 | 验证 DLL 搜索路径是否包含可写目录 |
| 3 | 验证 | 在可写目录中放置良性 DLL 进行测试 |

## 本地存储位置

| 位置 | 类型 | 风险 |
|----------|------|------|
| `%APPDATA%\<app>` | 配置文件、SQLite | 凭据存储 |
| `%LOCALAPPDATA%\<app>` | 缓存、日志 | 数据泄露 |
| `HKCU\Software\<app>` | 注册表设置 | 已存储凭据 |
| 应用安装目录 | 配置文件 | 硬编码密钥 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `sqlite3` | 标准库 | 审计本地 SQLite 数据库 |
| `re` | 标准库 | 凭据/URL 模式匹配 |
| `subprocess` | 标准库 | 执行系统分析工具 |
| `pathlib` | 标准库 | 文件系统遍历 |

## 参考资料

- OWASP Thick Client Top 10: https://owasp.org/www-project-thick-client-top-10/
- dnSpy: https://github.com/dnSpy/dnSpy
- Procmon: https://learn.microsoft.com/en-us/sysinternals/downloads/procmon
- Frida: https://frida.re/docs/home/
