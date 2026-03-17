# 使用 Snyk 进行 SCA 依赖扫描 - API 参考

## Snyk CLI 命令

### snyk test
扫描项目依赖项中的已知漏洞。

```bash
snyk test --json --severity-threshold=high
snyk test --json --all-projects          # 单体仓库支持
snyk test --json --file=package-lock.json
```

退出码：
- 0：未发现漏洞
- 1：发现漏洞
- 2：失败（缺少清单、认证错误）

### snyk monitor
在 snyk.io 上创建项目快照用于持续监控。

```bash
snyk monitor --json --project-name="my-app"
```

### snyk auth
使用 Snyk API 令牌认证。

```bash
snyk auth <API_TOKEN>
export SNYK_TOKEN=<API_TOKEN>
```

## JSON 输出结构

### 测试结果字段

| 字段 | 类型 | 描述 |
|------|------|------|
| `vulnerabilities` | array | 漏洞对象列表 |
| `ok` | boolean | 若无漏洞则为 True |
| `dependencyCount` | int | 已扫描的依赖项总数 |
| `packageManager` | string | npm、pip、maven 等 |
| `uniqueCount` | int | 唯一漏洞数量 |

### 漏洞对象

| 字段 | 类型 | 描述 |
|------|------|------|
| `id` | string | Snyk 漏洞 ID（例如 `SNYK-JS-LODASH-590103`） |
| `title` | string | 人类可读的标题 |
| `severity` | string | critical、high、medium、low |
| `cvssScore` | float | CVSS v3.1 评分（0-10） |
| `packageName` | string | 受影响的包名称 |
| `version` | string | 已安装版本 |
| `fixedIn` | array | 包含修复的版本 |
| `exploit` | string | 利用成熟度：Mature、Proof of Concept、Not Defined |
| `isUpgradable` | boolean | 是否可通过升级直接依赖修复 |
| `isPatchable` | boolean | 是否有 Snyk 补丁可用 |
| `from` | array | 从根到该依赖的路径 |

## SARIF 集成

Snyk 结果可转换为 SARIF 2.1.0 格式用于 GitHub 代码扫描。SARIF schema 位于：
`https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json`

## 严重性映射

| Snyk 严重性 | CVSS 范围 | SARIF 级别 |
|------------|----------|-----------|
| critical | 9.0 - 10.0 | error |
| high | 7.0 - 8.9 | error |
| medium | 4.0 - 6.9 | warning |
| low | 0.1 - 3.9 | warning |

## CLI 用法

```bash
python agent.py --project /app --severity high --max-critical 0 --max-high 5 --output report.json
```
