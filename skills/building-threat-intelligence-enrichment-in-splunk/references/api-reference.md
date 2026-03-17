# API 参考：在 Splunk 中构建威胁情报富化

## Splunk KV Store REST API
```bash
# 创建集合
curl -k -u admin:pass -X POST \
  "https://localhost:8089/servicesNS/nobody/SA-ThreatIntelligence/storage/collections/config" \
  -d name=ip_intel

# 插入记录
curl -k -u admin:pass -X POST \
  "https://localhost:8089/servicesNS/nobody/SA-ThreatIntelligence/storage/collections/data/ip_intel" \
  -H "Content-Type: application/json" \
  -d '{"ip":"198.51.100.42","threat_key":"c2_server","weight":"3"}'

# 批量插入
curl -k -u admin:pass -X POST \
  "https://localhost:8089/servicesNS/nobody/SA-ThreatIntelligence/storage/collections/data/ip_intel/batch_save" \
  -H "Content-Type: application/json" \
  -d '[{"ip":"1.2.3.4","threat_key":"malware"},{"ip":"5.6.7.8","threat_key":"c2"}]'
```

## Splunk Enterprise Security TI 框架
| 集合 | 查询表 | 数据模型 |
|------|--------|---------|
| ip_intel | ip_intel_lookup | Network_Traffic |
| domain_intel | domain_intel_lookup | Network_Resolution |
| file_intel | file_intel_lookup | Endpoint |
| email_intel | email_intel_lookup | Email |
| http_intel | http_intel_lookup | Web |

## SPL 威胁匹配
```spl
| tstats summariesonly=t count from datamodel=Network_Traffic
  by All_Traffic.dest_ip
| rename All_Traffic.dest_ip as ip
| lookup ip_intel_lookup ip OUTPUT threat_key description
| where isnotnull(threat_key)
```

## AlienVault OTX API
```bash
# 获取 pulse 指标
curl "https://otx.alienvault.com/api/v1/pulses/PULSE_ID/indicators"

# 搜索 pulse
curl -H "X-OTX-API-KEY: $OTX_KEY" \
  "https://otx.alienvault.com/api/v1/search/pulses?q=ransomware&page=1"
```

## Splunk Python SDK
```python
import splunklib.client as client

service = client.connect(
    host="localhost", port=8089,
    username="admin", password="changeme"
)

# 访问 KV Store 集合
collection = service.kvstore["ip_intel"]
collection.data.insert(json.dumps({
    "ip": "198.51.100.42",
    "threat_key": "c2_server"
}))
```
