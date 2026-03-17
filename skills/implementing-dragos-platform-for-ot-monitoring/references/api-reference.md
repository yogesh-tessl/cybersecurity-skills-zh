# API参考：为OT监控实现Dragos平台

## Dragos平台API

```python
import requests
headers = {"Authorization": "Bearer <api_key>"}
base = "https://dragos-platform/api/v1"

assets = requests.get(f"{base}/assets", headers=headers).json()
detections = requests.get(f"{base}/detections", headers=headers).json()
vulns = requests.get(f"{base}/vulnerabilities", headers=headers).json()
```

## 监控的OT协议

| 协议 | 端口 | 使用场景 |
|------|------|---------|
| Modbus/TCP | 502 | PLC通信 |
| EtherNet/IP | 44818 | 工业自动化 |
| DNP3 | 20000 | SCADA/公用事业 |
| OPC UA | 4840 | 工业物联网 |
| S7comm | 102 | 西门子PLC |
| BACnet | 47808 | 楼宇自动化 |
| IEC 61850 MMS | 102 | 电网 |

## 检测类别

| 类别 | 描述 | 严重程度 |
|------|------|---------|
| 新资产 | OT网络上出现未知设备 | HIGH |
| 协议异常 | 异常命令/响应 | HIGH |
| 固件变更 | PLC固件被修改 | CRITICAL |
| 程序变更 | 梯形图逻辑被修改 | CRITICAL |
| 未授权访问 | IT设备出现在OT区域 | HIGH |

## ICS-CERT漏洞订阅源

```bash
# Dragos WorldView情报订阅源集成
curl "https://dragos-platform/api/v1/worldview/advisories" \
  -H "Authorization: Bearer $KEY"
```

### 参考资料

- Dragos平台: https://www.dragos.com/platform/
- IEC 62443: https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards
- CISA ICS公告: https://www.cisa.gov/news-events/ics-advisories
