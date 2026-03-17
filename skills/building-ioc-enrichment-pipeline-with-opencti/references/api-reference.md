# API 参考：使用 OpenCTI 构建 IOC 富化（Enrichment）流水线

## pycti — OpenCTI Python 客户端

### 安装

```bash
pip install pycti
```

### 客户端初始化

```python
from pycti import OpenCTIApiClient

client = OpenCTIApiClient(
    url="http://localhost:8080",
    token=os.environ.get("OPENCTI_TOKEN", "")
)
```

### 指标（Indicator）操作

```python
# 按条件筛选指标列表
filters = {
    "mode": "and",
    "filters": [{"key": "value", "values": ["198.51.100.42"]}],
    "filterGroups": []
}
indicators = client.indicator.list(filters=filters)

# 创建指标
client.indicator.create(
    name="Malicious IP",
    pattern="[ipv4-addr:value = '198.51.100.42']",
    pattern_type="stix",
    x_opencti_score=80,
    valid_from="2025-01-01T00:00:00Z"
)
```

### 可观测对象（Observable）操作

```python
# 搜索可观测对象
obs = client.stix_cyber_observable.list(filters=filters)

# 创建可观测对象
client.stix_cyber_observable.create(
    observableData={
        "type": "ipv4-addr",
        "value": "198.51.100.42"
    }
)
```

### 关系（Relationship）查询

```python
# 获取实体的关联关系
rels = client.stix_core_relationship.list(
    filters={
        "mode": "and",
        "filters": [{"key": "fromId", "values": [entity_id]}],
        "filterGroups": []
    }
)
```

## OpenCTI GraphQL API

### 端点

```
POST /graphql
Authorization: Bearer <token>
Content-Type: application/json
```

### 查询示例

```graphql
query {
  indicators(filters: {
    mode: and
    filters: [{ key: "value", values: ["198.51.100.42"] }]
    filterGroups: []
  }) {
    edges {
      node {
        id
        pattern
        x_opencti_score
        createdBy { name }
        objectLabel { value }
      }
    }
  }
}
```

## STIX 指标模式

| 类型 | STIX 模式 |
|------|-------------|
| IPv4 | `[ipv4-addr:value = '1.2.3.4']` |
| 域名 | `[domain-name:value = 'evil.com']` |
| URL | `[url:value = 'https://evil.com']` |
| SHA-256 | `[file:hashes.'SHA-256' = 'abc...']` |
| MD5 | `[file:hashes.MD5 = 'def...']` |
| 邮箱 | `[email-addr:value = 'attacker@evil.com']` |
