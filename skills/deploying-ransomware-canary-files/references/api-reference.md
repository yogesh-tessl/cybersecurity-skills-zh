# API 参考：部署勒索软件诱饵文件

## 诱饵文件部署

| 函数 | 参数 | 返回值 |
|------|------|--------|
| `deploy_canary_files(target_dirs, custom_files)` | 目录列表，可选自定义文件字典 | 包含已部署文件路径和哈希的清单 |
| `compute_sha256(filepath)` | 文件路径字符串 | SHA-256 十六进制摘要 |
| `compute_entropy(filepath)` | 文件路径字符串 | 香农熵值浮点数（0-8） |

## 监控函数

| 函数 | 参数 | 返回值 |
|------|------|--------|
| `start_monitoring(manifest_path, config)` | 清单 JSON 路径，告警配置字典 | 阻塞直到中断 |
| `verify_canary_integrity(manifest_path)` | 清单 JSON 路径 | 包含完整/修改/缺失计数的字典 |
| `simulate_ransomware_test(manifest_path)` | 清单 JSON 路径 | 测试结果列表 |

## CanaryFileHandler 事件

| 事件 | Handler 方法 | 触发条件 |
|------|-------------|---------|
| 文件修改 | `on_modified(event)` | 检测到内容变更 |
| 文件删除 | `on_deleted(event)` | 诱饵文件被删除 |
| 文件重命名 | `on_moved(event)` | 诱饵文件被重命名或移动 |
| 新文件创建 | `on_created(event)` | 在监控目录中检测到勒索软件说明文件 |

## 告警渠道

| 渠道 | 函数 | 所需配置 |
|------|------|---------|
| Slack | `send_slack_alert(data, webhook_url)` | `slack_webhook` URL |
| Email | `send_email_alert(data, host, port, sender, recipients)` | SMTP 服务器详情 |
| Syslog | `send_syslog_alert(data, server, port)` | Syslog 服务器地址 |
| 文件 | 自动 | 写入 `canary_alerts.jsonl` |

## 勒索软件扩展名检测

| 监控的扩展名 |
|-------------|
| `.encrypted`, `.locked`, `.lockbit`, `.crypt`, `.enc` |
| `.ransom`, `.pay`, `.aes`, `.rsa`, `.cry` |
| `.ryk`, `.revil`, `.conti`, `.hive`, `.black`, `.basta` |

## CLI 用法

```bash
# 部署诱饵文件
python agent.py --action deploy --dirs /srv/shares /home/admin/Documents

# 使用 Slack 告警监控诱饵文件
python agent.py --action monitor --slack-webhook https://hooks.slack.com/...

# 验证诱饵文件完整性
python agent.py --action verify

# 测试检测管道
python agent.py --action test
```

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `watchdog` | >=3.0 | 文件系统事件监控 |
| `requests` | >=2.28 | Slack Webhook 集成 |
| `psutil` | >=5.9 | 进程信息采集 |
| `hashlib` | 标准库 | SHA-256 文件哈希 |
| `smtplib` | 标准库 | SMTP 邮件告警 |

## 参考资料

- Elastic Security Labs 勒索软件诱饵文件：https://www.elastic.co/security-labs/ransomware-in-the-honeypot-how-we-capture-keys
- Huntress 勒索软件诱饵：https://support.huntress.io/hc/en-us/articles/4404005167763
- Python Watchdog 文档：https://python-watchdog.readthedocs.io/
- CISA #StopRansomware 指南：https://www.cisa.gov/stopransomware/ransomware-guide
