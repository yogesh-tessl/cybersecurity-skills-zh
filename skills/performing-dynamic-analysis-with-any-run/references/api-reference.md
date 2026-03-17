# API 参考：使用 ANY.RUN 进行动态分析

## ANY.RUN API v1

| 端点 | 方法 | 说明 |
|------|------|------|
| `/v1/analysis` | POST | 提交文件或 URL 进行分析 |
| `/v1/analysis/{taskid}` | GET | 获取完整分析报告 |
| `/v1/analysis/{taskid}/ioc` | GET | 获取提取的 IoC |
| `/v1/analysis/{taskid}/download/{type}` | GET | 下载 PCAP、截图或投放文件 |

## 提交参数

| 参数 | 类型 | 说明 |
|------|------|------|
| `file` | file | 待分析的恶意软件样本（multipart 上传） |
| `obj_url` | string | 在浏览器中分析的 URL |
| `env_os` | string | 操作系统：`windows-7`、`windows-10`、`windows-11` |
| `env_bitness` | int | 架构：32 或 64 |
| `opt_privacy_type` | string | `public`、`private` 或 `bylink` |
| `opt_timeout` | int | 分析超时时间（秒，60-660） |
| `opt_network_connect` | bool | 分析期间允许访问互联网 |
| `opt_network_fakenet` | bool | 使用虚假网络服务 |

## 报告结构

| 字段 | 说明 |
|------|------|
| `analysis.scores.verdict` | 总体判定及威胁级别 |
| `analysis.processes[]` | 带命令行的进程树 |
| `analysis.network.dnsRequests[]` | 样本发出的 DNS 查询 |
| `analysis.network.httpRequests[]` | 带 URL 和方法的 HTTP 请求 |
| `analysis.network.connections[]` | TCP/UDP 连接 |
| `analysis.mitre[]` | 映射的 MITRE ATT&CK 技术 |
| `analysis.tags[]` | 恶意软件家族和行为标签 |

## 官方 Python SDK（anyrun-sdk）

| 类 / 方法 | 说明 |
|-----------|------|
| `SandboxConnector.windows(api_key)` | 创建 Windows 分析沙箱连接器（上下文管理器） |
| `SandboxConnector.linux(api_key)` | 创建 Linux 分析沙箱连接器（上下文管理器） |
| `connector.run_file_analysis(filepath)` | 提交本地文件，返回 `analysis_id` |
| `connector.run_url_analysis(url)` | 提交 URL 进行浏览器分析，返回 `analysis_id` |
| `connector.get_task_status(analysis_id)` | 生成器，持续产生状态更新直至完成 |
| `connector.get_analysis_verdict(analysis_id)` | 返回判定字符串（malicious/suspicious/clean） |
| `connector.get_analysis_report(analysis_id)` | 返回完整分析报告字典 |

## 主要库

- **anyrun-sdk**（`pip install anyrun-sdk`）：官方 ANY.RUN Python SDK，包含 `SandboxConnector`
- **requests**（`pip install requests`）：REST API 备用 HTTP 客户端
- **time**（标准库）：轮询分析完成状态
- **json**（标准库）：解析和导出分析结果

## 配置

| 变量 | 说明 |
|------|------|
| `ANYRUN_API_KEY` | ANY.RUN API 密钥（从账户设置获取） |

## 速率限制

| 套餐 | 每日提交次数 | 每分钟 API 调用次数 |
|------|------------|-------------------|
| 免费版 | 5 次（公开） | 10 |
| Hunter | 无限（私有） | 60 |
| 企业版 | 无限 | 120 |

## 参考资料

- [ANY.RUN API 文档](https://any.run/api-documentation/)
- [ANY.RUN 公开报告](https://app.any.run/submissions)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [ANY.RUN 博客](https://any.run/cybersecurity-blog/)
