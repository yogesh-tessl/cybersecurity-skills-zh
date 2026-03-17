# API 参考：在 Web 服务器中狩猎 Webshell

## 香农熵计算

```python
import math

def shannon_entropy(data: bytes) -> float:
    freq = {}
    for byte in data:
        freq[byte] = freq.get(byte, 0) + 1
    length = len(data)
    return -sum((c/length) * math.log2(c/length) for c in freq.values())

# 阈值：> 5.5 可疑，> 6.5 很可能已混淆
```

## Webshell 检测模式

| 模式 | 语言 | 风险 |
|------|------|------|
| `eval()` | PHP | HIGH |
| `base64_decode()` | PHP | HIGH |
| `system()` / `passthru()` | PHP | CRITICAL |
| `shell_exec()` / `exec()` | PHP | CRITICAL |
| `$_GET/$_POST` + `eval` | PHP | CRITICAL |
| `Runtime.getRuntime().exec` | JSP | CRITICAL |
| `Server.CreateObject` | ASP | HIGH |

## Webshell YARA 规则

```yara
rule webshell_php_generic {
    meta:
        description = "Generic PHP webshell"
    strings:
        $eval = "eval(" ascii nocase
        $b64 = "base64_decode(" ascii nocase
        $system = "system(" ascii nocase
        $input = /\$_(GET|POST|REQUEST)\s*\[/ ascii
    condition:
        $input and ($eval or $b64 or $system)
}
```

## 文件系统扫描

```python
from pathlib import Path
SCRIPT_EXTS = {".php", ".asp", ".aspx", ".jsp", ".jspx", ".cgi"}
for f in Path("/var/www/html").rglob("*"):
    if f.suffix.lower() in SCRIPT_EXTS:
        entropy = shannon_entropy(f.read_bytes())
```

## NeoPI（Webshell 检测工具）

```bash
python neopi.py /var/www/html -a  # 运行所有测试
# 测试项：熵值、最长单词、符合指数、特征签名
```

### 参考资料

- MITRE T1505.003: https://attack.mitre.org/techniques/T1505/003/
- NeoPI: https://github.com/Neohapsis/NeoPI
- YARA: https://yara.readthedocs.io/
