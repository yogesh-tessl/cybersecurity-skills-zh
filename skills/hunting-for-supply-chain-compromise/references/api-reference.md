# API 参考：狩猎供应链入侵

## NPM 锁文件分析

```python
import json
data = json.load(open("package-lock.json"))
packages = data.get("packages", {})
for name, info in packages.items():
    resolved = info.get("resolved", "")
    has_script = info.get("hasInstallScript", False)
```

## pip-audit

```bash
pip-audit --format=json --output=audit.json
pip-audit --require=requirements.txt --desc
```

```python
# 编程方式使用
from pip_audit._cli import audit
# 或解析 JSON 输出
import subprocess, json
result = subprocess.run(["pip-audit", "--format=json"], capture_output=True, text=True)
vulns = json.loads(result.stdout)
```

## 哈希验证

```python
import hashlib
sha = hashlib.sha256()
with open("binary.exe", "rb") as f:
    for chunk in iter(lambda: f.read(8192), b""):
        sha.update(chunk)
print(sha.hexdigest())
```

## 依赖项混淆检查

| 注册表 | 检查命令 | 风险 |
|--------|---------|------|
| npm | `npm view <pkg> name` | 包是否公开存在 |
| PyPI | `pip index versions <pkg>` | 包是否公开存在 |
| Maven | `mvn dependency:resolve` | 工件是否在 Maven Central |

## Splunk SPL——构建异常检测

```spl
index=cicd sourcetype=build_logs
| where match(_raw, "(?i)(curl.*\|.*sh|wget.*chmod|--registry\s+http)")
| table _time build_id job_name _raw
```

## 供应链指标

| 指标 | 严重性 | 类别 |
|------|--------|------|
| 已知受损包 | 严重 | 包接管 |
| 非标准注册表 URL | 高 | 依赖项混淆 |
| 依赖项中的安装脚本 | 中 | 安装后钩子 |
| Git URL 依赖项 | 中 | 未固定源 |
| CI 中管道到 shell | 严重 | 远程代码执行 |
