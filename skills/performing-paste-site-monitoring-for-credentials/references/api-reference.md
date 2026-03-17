# API 参考：执行粘贴站点凭证监控

## 使用的库
- **requests**：HIBP API v3，用于泄露和粘贴查询
- **re**：凭证模式匹配（邮件:密码、API 密钥、AWS 密钥、JWT）
- **time**：HIBP API 速率限制（请求间隔 1.6 秒）

## CLI 接口
```
python agent.py [--api-key <hibp_key>] check --email user@example.com
python agent.py [--api-key <hibp_key>] pastes --email user@example.com
python agent.py [--api-key <hibp_key>] bulk --domain example.com --emails employee_list.txt
python agent.py scan --file paste_dump.txt
python agent.py [--api-key <hibp_key>] report --domain example.com --emails employees.txt
```

## 核心函数

### `check_haveibeenpwned(email, api_key)` — 泄露数据库查询
**端点：** `GET /api/v3/breachedaccount/{email}`

### `check_paste_dumps(email, api_key)` — 粘贴站点暴露检查
**端点：** `GET /api/v3/pasteaccount/{email}`

### `bulk_check_domain(domain, email_list_file, api_key)` — 组织范围扫描
请求间速率限制为 1.6 秒。每次最多检查 50 个邮箱。

### `scan_text_for_credentials(text_file)` — 基于模式的凭证检测
模式：邮件:密码、用户名:密码、API 密钥、AWS 密钥（AKIA*）、私钥、JWT。

### `generate_exposure_report(...)` — 管理层暴露摘要报告

## 速率限制
HIBP 免费版：约 1 次请求/1.6 秒。代理自动在请求之间休眠。

## 依赖项
```
pip install requests
```
