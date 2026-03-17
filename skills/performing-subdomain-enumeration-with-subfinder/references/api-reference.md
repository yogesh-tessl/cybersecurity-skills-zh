# API 参考：使用 Subfinder 进行子域名枚举

## Subfinder CLI 选项

| 标志 | 描述 |
|------|-------------|
| `-d <domain>` | 要枚举的目标域名 |
| `-dL <file>` | 包含域名列表的文件 |
| `-o <file>` | 结果输出文件 |
| `-oJ` | JSON Lines 输出格式 |
| `-oD <dir>` | 输出目录（每个域名一个文件） |
| `-all` | 使用所有被动源（较慢但更彻底） |
| `-silent` | 仅在输出中显示子域名 |
| `-recursive` | 枚举已发现子域名的子域名 |
| `-s <src1,src2>` | 仅使用指定的源 |
| `-es <src>` | 排除特定源 |
| `-cs` | 显示每个子域名的来源 |
| `-rate-limit <n>` | 每秒最大请求数 |
| `-t <n>` | 并发线程数 |

## httpx CLI 选项

| 标志 | 描述 |
|------|-------------|
| `-l <file>` | 包含主机的输入文件 |
| `-ports <p1,p2>` | 要探测的端口 |
| `-status-code` | 显示 HTTP 状态码 |
| `-title` | 显示页面标题 |
| `-tech-detect` | 检测 Web 技术 |
| `-json` | JSON 输出格式 |
| `-silent` | 隐藏横幅 |

## dnsx CLI 选项

| 标志 | 描述 |
|------|-------------|
| `-l <file>` | 包含主机的输入文件 |
| `-a` | 解析 A 记录 |
| `-cname` | 解析 CNAME 记录 |
| `-resp` | 显示响应数据 |
| `-json` | JSON 输出 |

## 被动源

| 源 | 是否需要 API 密钥 |
|--------|-----------------|
| crt.sh | 否 |
| VirusTotal | 是 |
| Shodan | 是 |
| SecurityTrails | 是 |
| Censys | 是 |
| Chaos（ProjectDiscovery） | 是 |
| AlienVault OTX | 否 |
| HackerTarget | 否 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `subprocess` | 标准库 | 执行 subfinder、httpx、dnsx CLI |
| `json` | 标准库 | 解析 JSON Lines 输出 |
| `pathlib` | 标准库 | 文件路径管理 |

## 参考资料

- Subfinder GitHub：https://github.com/projectdiscovery/subfinder
- httpx GitHub：https://github.com/projectdiscovery/httpx
- dnsx GitHub：https://github.com/projectdiscovery/dnsx
- Subfinder 配置：https://docs.projectdiscovery.io/tools/subfinder/install
