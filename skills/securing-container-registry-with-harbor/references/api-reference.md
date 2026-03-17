# API 参考：使用 Harbor 保护容器镜像仓库

## Harbor REST API v2.0

| 方法 | 端点 | 描述 |
|------|------|------|
| GET | `/api/v2.0/projects` | 列出所有项目 |
| PUT | `/api/v2.0/projects/{name}` | 更新项目设置 |
| GET | `/api/v2.0/configurations` | 获取系统配置 |
| PUT | `/api/v2.0/configurations` | 更新系统配置 |
| GET | `/api/v2.0/projects/{name}/members` | 列出项目成员 |
| POST | `/api/v2.0/projects/{name}/members` | 添加成员 |
| GET | `/api/v2.0/projects/{name}/immutabletagrules` | 列出标签规则 |
| GET | `/api/v2.0/audit-logs` | 获取审计日志 |
| GET | `/api/v2.0/projects/{name}/repositories/{repo}/artifacts/{ref}/additions/vulnerabilities` | 获取扫描结果 |

## Harbor 角色

| 角色 ID | 名称 | 权限 |
|---------|------|------|
| 1 | ProjectAdmin | 完整项目控制权 |
| 2 | Maintainer | 推送/拉取/扫描/签名 |
| 3 | Developer | 推送和拉取镜像 |
| 4 | Guest | 仅拉取镜像 |
| 5 | LimitedGuest | 拉取特定仓库 |

## 安全元数据字段

| 字段 | 取值 | 描述 |
|------|------|------|
| `auto_scan` | true/false | 推送时自动扫描镜像 |
| `prevent_vul` | true/false | 阻止有漏洞的镜像 |
| `severity` | critical/high/medium | 阻止阈值 |
| `enable_content_trust` | true/false | Notary 签名 |
| `enable_content_trust_cosign` | true/false | Cosign 验证 |
| `public` | true/false | 项目公开访问 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `requests` | >=2.28 | Harbor REST API 调用 |
| `json` | 标准库 | 解析 API 响应 |

## 参考资料

- Harbor 文档：https://goharbor.io/docs/
- Harbor API 规范：https://editor.swagger.io/?url=https://raw.githubusercontent.com/goharbor/harbor/main/api/v2.0/swagger.yaml
- Harbor GitHub：https://github.com/goharbor/harbor
