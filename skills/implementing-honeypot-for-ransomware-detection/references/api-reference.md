# API 参考：实施勒索软件检测蜜罐

## 诱饵文件策略

| 命名规则 | 扩展名 | 用途 |
|---------|--------|------|
| `!Accounting_*` | .docx, .xlsx | 字母顺序排在最前 |
| `~$Confidential_*` | .pdf, .csv | 模拟 Office 临时/打开文件 |
| `!Payroll_*` | .xlsx, .bak | 高价值诱饵 |

## 完整性监控

```python
import hashlib
from pathlib import Path
content = Path("canary.docx").read_bytes()
sha256 = hashlib.sha256(content).hexdigest()
```

## 勒索软件扩展名指标

| 扩展名 | 勒索软件家族 |
|--------|------------|
| `.encrypted` | 通用 |
| `.locked` | LockBit, GandCrab |
| `.crypto` | CryptoLocker 变种 |
| `.ransom` | 通用 |
| `.enc` | 各类 |

## Samba 蜜罐共享（full_audit VFS）

```ini
[FinanceArchive]
    path = /srv/honeypot
    vfs objects = full_audit
    full_audit:success = open opendir write rename unlink
    full_audit:failure = open
    full_audit:facility = LOCAL7
    full_audit:priority = NOTICE
```

## Thinkst Canary API

```bash
# 列出事件
curl "https://DOMAIN.canary.tools/api/v1/incidents/all" \
  -d auth_token=TOKEN

# 确认事件
curl "https://DOMAIN.canary.tools/api/v1/incident/acknowledge" \
  -d auth_token=TOKEN -d incident=INC_ID
```

## 检测阈值

| 指标 | 阈值 | 严重程度 |
|------|------|---------|
| 60 秒内修改文件数 | > 50 | CRITICAL |
| 诱饵文件被删除 | 任意 | CRITICAL |
| 诱饵文件哈希变更 | 任意 | CRITICAL |
| 已知勒索软件扩展名 | 任意 | CRITICAL |

## 参考资料

- Thinkst Canary：https://canary.tools/
- CISA 勒索软件指南：https://www.cisa.gov/stopransomware
- Canarytokens：https://canarytokens.org/
