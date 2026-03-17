# API 参考：使用 OWASP Threat Dragon 执行威胁建模

## Threat Dragon JSON 模型结构

| 字段 | 描述 |
|-------|-------------|
| `version` | Threat Dragon 版本（如 "2.2.0"） |
| `summary.title` | 威胁模型名称 |
| `summary.owner` | 模型所有者 |
| `detail.diagrams[]` | DFD 图表数组 |
| `detail.diagrams[].cells[]` | 图表中的 DFD 元素 |
| `detail.diagrams[].diagramType` | 方法论（STRIDE、LINDDUN、CIA） |

## DFD 元素类型

| 类型 | Threat Dragon 类 | STRIDE 类别 |
|------|--------------------|--------------------|
| 处理（Process） | `tm.Process` | S、T、R、I、D、E |
| 数据存储（Data Store） | `tm.Store` | T、I、D |
| 数据流（Data Flow） | `tm.Flow` | T、I、D |
| 外部实体（External Entity） | `tm.Actor` | S、R |
| 信任边界（Trust Boundary） | `tm.Boundary` | 不适用 |

## STRIDE 类别

| 字母 | 威胁 | 缓解措施 |
|--------|--------|------------|
| S | 欺骗（Spoofing） | 强认证、MFA |
| T | 篡改（Tampering） | 完整性检查、HMAC |
| R | 抵赖（Repudiation） | 审计日志记录 |
| I | 信息泄露（Information Disclosure） | 加密、最小权限 |
| D | 拒绝服务（Denial of Service） | 速率限制、自动扩缩容 |
| E | 权限提升（Elevation of Privilege） | RBAC、授权检查 |

## 威胁状态值

| 状态 | 描述 |
|--------|-------------|
| Open | 威胁需要缓解 |
| Mitigated | 控制措施已解决该威胁 |
| Not Applicable | 威胁不适用 |

## Docker 部署

```bash
docker run -p 3000:3000 \
  -e ENCRYPTION_JWT_SIGNING_KEY=$(openssl rand -hex 32) \
  -e ENCRYPTION_JWT_REFRESH_SIGNING_KEY=$(openssl rand -hex 32) \
  owasp/threat-dragon:latest
```

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `json` | 标准库 | Threat Dragon 模型序列化 |
| `uuid` | 标准库 | 生成唯一元素 ID |

## 参考资料

- OWASP Threat Dragon: https://owasp.org/www-project-threat-dragon/
- Threat Dragon GitHub: https://github.com/OWASP/threat-dragon
- STRIDE 模型: https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats
- LINDDUN: https://www.linddun.org/
