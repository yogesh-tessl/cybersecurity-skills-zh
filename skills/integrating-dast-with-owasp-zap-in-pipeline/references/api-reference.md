# API 参考：OWASP ZAP DAST 管道集成

## ZAP Docker 扫描脚本

### 基线扫描（仅被动）
```bash
docker run --rm -v $(pwd):/zap/wrk zaproxy/zap-stable \
  zap-baseline.py -t https://target.com -J report.json -I
```

### 完整扫描（主动 + 被动）
```bash
docker run --rm -v $(pwd):/zap/wrk zaproxy/zap-stable \
  zap-full-scan.py -t https://target.com -J report.json -m 5 -I
```

### API 扫描（OpenAPI/Swagger）
```bash
docker run --rm -v $(pwd):/zap/wrk zaproxy/zap-stable \
  zap-api-scan.py -t https://target.com/openapi.json -f openapi -J report.json
```

### 返回码
| 代码 | 含义 |
|------|------|
| 0 | 无超过阈值的告警 |
| 1 | 发现警告 |
| 2 | 发现失败 |

### 常用标志
| 标志 | 描述 |
|------|------|
| `-t` | 目标 URL |
| `-J` | JSON 报告文件名 |
| `-m` | 最大扫描时长（分钟） |
| `-I` | 警告时不返回失败 |
| `-f` | API 规范格式（`openapi`、`soap`） |
| `-r` | HTML 报告文件名 |
| `-c` | 规则调优配置文件 |

## ZAP JSON 报告结构
```json
{"site": [{"alerts": [{"name": "...", "riskdesc": "High (Medium)",
  "cweid": "79", "count": 3, "solution": "..."}]}]}
```

### 风险级别
| 级别 | 操作 |
|------|------|
| High | 阻止部署 |
| Medium | 需要审查 |
| Low | 作为技术债跟踪 |
| Informational | 仅记录 |

## 参考资料
- ZAP Docker：https://www.zaproxy.org/docs/docker/
- ZAP 自动化：https://www.zaproxy.org/docs/automate/
