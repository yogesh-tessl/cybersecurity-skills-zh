# API 参考：使用 Apigee 实施 API 威胁防护

## JSONThreatProtection 策略

```xml
<JSONThreatProtection name="JSON-Threat">
    <ObjectEntryCount>25</ObjectEntryCount>
    <ArrayElementCount>100</ArrayElementCount>
    <ContainerDepth>5</ContainerDepth>
    <StringValueLength>500</StringValueLength>
    <Source>request</Source>
</JSONThreatProtection>
```

## SpikeArrest 策略

```xml
<SpikeArrest name="Spike-Arrest">
    <Rate>30ps</Rate>
    <Identifier ref="request.header.x-api-key"/>
</SpikeArrest>
```

## RegularExpressionProtection 策略

```xml
<RegularExpressionProtection name="Regex-Protect">
    <Source>request</Source>
    <QueryParam name="*">
        <Pattern>[\s]*((delete)|(exec)|(drop\s*table))</Pattern>
    </QueryParam>
</RegularExpressionProtection>
```

## Apigee 管理 API

```bash
# 部署代理版本
curl -X POST "https://apigee.googleapis.com/v1/organizations/{org}/environments/{env}/apis/{api}/revisions/{rev}/deployments" \
  -H "Authorization: Bearer $(gcloud auth print-access-token)"

# 列出已部署的代理
curl "https://apigee.googleapis.com/v1/organizations/{org}/apis" \
  -H "Authorization: Bearer $(gcloud auth print-access-token)"
```

## 推荐策略限制值

| 配置项 | 推荐值 | 说明 |
|--------|--------|------|
| ContainerDepth | 5 | JSON 嵌套深度 |
| StringValueLength | 500 | 字符串最大长度 |
| ObjectEntryCount | 25 | 对象最大键数 |
| SpikeArrest Rate | 30ps | 每秒请求数 |

### 参考资料

- Apigee Policies: https://cloud.google.com/apigee/docs/api-platform/reference/policies
- Apigee Security: https://cloud.google.com/apigee/docs/api-platform/security
