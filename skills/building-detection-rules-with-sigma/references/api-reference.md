# API 参考：使用 Sigma 构建检测规则

## pySigma (sigma-cli)

```python
from sigma.rule import SigmaRule
from sigma.collection import SigmaCollection
from sigma.backends.splunk import SplunkBackend
from sigma.pipelines.splunk import splunk_windows_pipeline

# 加载并解析 Sigma 规则
rule = SigmaRule.from_yaml(open("rule.yml").read())
print(rule.title, rule.id, rule.level, rule.status)

# 转换为 Splunk SPL
pipeline = splunk_windows_pipeline()
backend = SplunkBackend(pipeline)
queries = backend.convert_rule(rule)
for q in queries:
    print(q)

# 保存的搜索输出格式
saved = backend.convert_rule(rule, output_format="savedsearches")

# 批量转换规则集
collection = SigmaCollection.load_ruleset(["./rules/"])
output = backend.convert(collection)
```

## Sigma 规则关键字段

| 字段 | 必填 | 说明 |
|-------|----------|-------------|
| `title` | 是 | 规则简短名称 |
| `id` | 是 | 规则的 UUID |
| `status` | 是 | test、experimental、stable |
| `level` | 是 | informational、low、medium、high、critical |
| `logsource` | 是 | category、product、service |
| `detection` | 是 | 选择条件（Selection）+ 逻辑条件（Condition） |
| `tags` | 否 | ATT&CK 标签（attack.tXXXX） |

## 可用后端（pySigma）

| 包名 | 后端 | 目标平台 |
|---------|---------|--------|
| `pySigma-backend-splunk` | `SplunkBackend` | Splunk SPL |
| `pySigma-backend-elasticsearch` | `LuceneBackend` | Elastic/OpenSearch |
| `pySigma-backend-microsoft365defender` | `Microsoft365DefenderBackend` | KQL |
| `pySigma-backend-qradar` | `QRadarBackend` | AQL |

## sigma-cli 命令

```bash
# 转换单条规则
sigma convert -t splunk -p splunk_windows rule.yml

# 转换目录
sigma convert -t splunk -p splunk_windows ./rules/ -o output.txt

# 列出后端和管道
sigma list backends
sigma list pipelines

# 验证规则
sigma check rule.yml
```

### 参考资料

- pySigma: https://github.com/SigmaHQ/pySigma
- sigma-cli: https://github.com/SigmaHQ/sigma-cli
- Sigma 规则仓库: https://github.com/SigmaHQ/sigma
- SigmaHQ 文档: https://sigmahq.io/docs/guide/getting-started.html
