# 供应链攻击模拟参考

## 工具安装

```bash
pip install pip-audit python-Levenshtein requests
```

## PyPI JSON API

```bash
# 获取包元数据
curl https://pypi.org/pypi/{package_name}/json

# 获取特定版本
curl https://pypi.org/pypi/{package_name}/{version}/json
```

### 响应结构

```json
{
  "info": {
    "name": "requests",
    "version": "2.31.0",
    "author": "Kenneth Reitz",
    "author_email": "me@kennethreitz.org",
    "home_page": "https://requests.readthedocs.io",
    "summary": "Python HTTP for Humans."
  },
  "urls": [
    {
      "filename": "requests-2.31.0.tar.gz",
      "packagetype": "sdist",
      "digests": {
        "sha256": "942c5a758f98d790eaed1a29cb6eefc7f0edf3fcb0fce8aea3fbd5951d bfcfeb"
      }
    }
  ]
}
```

## pip-audit CLI

```bash
# 审计当前环境
pip-audit

# JSON 输出
pip-audit --format json

# 审计 requirements 文件
pip-audit -r requirements.txt

# 哈希检查模式（仅固定依赖）
pip-audit --require-hashes -r requirements.txt

# 自动修复漏洞
pip-audit --fix
```

## pip 哈希验证

```bash
# 带哈希验证的下载
pip download --no-deps --require-hashes -r requirements.txt

# 带哈希的 requirements.txt
requests==2.31.0 \
    --hash=sha256:942c5a758f98d790eaed1a29cb6eefc7f0edf3fcb0fce8aea3fbd5951dbfcfeb
```

## pypi-scan 域名抢注检测

```bash
# 安装
pip install pypi-scan

# 扫描某个包的域名抢注情况
pypi-scan --package requests

# 使用自定义编辑距离扫描
pypi-scan --package numpy --edit-distance 2
```

## Levenshtein 距离示例

| 包名 | 目标 | 距离 | 风险 |
|------|------|------|------|
| `reqeusts` | `requests` | 1 | 高 |
| `requets` | `requests` | 1 | 高 |
| `request` | `requests` | 1 | 高 |
| `numpys` | `numpy` | 1 | 高 |
| `pandsa` | `pandas` | 1 | 高 |
| `flaask` | `flask` | 1 | 高 |

## 依赖混淆测试结构

```json
[
  {"name": "my-internal-lib", "version": "1.2.0"},
  {"name": "company-utils", "version": "0.5.3"},
  {"name": "private-auth-sdk", "version": "2.1.0"}
]
```

## MITRE ATT&CK 映射

| 技术 | ID | 描述 |
|------|-----|------|
| 供应链攻击（Supply Chain Compromise） | T1195.001 | 入侵软件依赖 |
| 受信任开发者工具 | T1127 | 滥用包管理器信任 |
| 入侵工具传输 | T1105 | 下载恶意包 |

## 元数据异常指标

| 指标 | 风险 | 描述 |
|------|------|------|
| 一次性邮件作者 | 高 | 作者使用临时邮件服务 |
| 无主页/仓库 URL | 中 | 包没有可验证的来源 |
| 无作者信息 | 中 | 匿名包发布 |
| 描述极短 | 低 | 最少的包文档 |
| 近期首次上传 + 流行包名变体 | 严重 | 可能是域名抢注尝试 |
