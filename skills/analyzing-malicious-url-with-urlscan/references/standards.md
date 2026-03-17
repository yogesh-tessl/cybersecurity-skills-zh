# 标准与参考资料：使用 URLScan 分析恶意 URL

## MITRE ATT&CK 参考
- **T1566.002**：钓鱼（Phishing）：鱼叉式钓鱼（Spearphishing）链接
- **T1204.001**：用户执行：恶意链接
- **T1608.005**：暂存能力：链接目标
- **T1071.001**：应用层协议：Web 协议
- **T1102**：Web 服务（用于基于 Web 的 C2）

## URLScan.io API 参考
| 端点 | 方法 | 描述 |
|---|---|---|
| `/api/v1/scan/` | POST | 提交 URL 进行扫描 |
| `/api/v1/result/{uuid}/` | GET | 获取扫描结果 |
| `/api/v1/search/?q=` | GET | 搜索扫描数据库 |
| `/api/v1/result/{uuid}/screenshot/` | GET | 获取页面截图 |
| `/api/v1/result/{uuid}/dom/` | GET | 获取渲染后的 DOM |

### 搜索查询语法
- `domain:example.com`——按域名搜索
- `ip:1.2.3.4`——按 IP 搜索
- `server:nginx`——按 Web 服务器搜索
- `filename:login.php`——按文件名搜索
- `hash:abc123`——按资源哈希搜索
- `page.domain:example.com AND date:>now-7d`——组合查询

## 行业标准
- **NIST SP 800-83**：恶意软件事件预防和处理指南
- **NIST SP 800-86**：将取证技术集成到事件响应的指南
- **RFC 3986**：统一资源标识符（URI）语法

## URL 分类指标
| 指标 | 风险级别 | 描述 |
|---|---|---|
| 域名年龄 < 7 天 | 严重 | 非常近期注册 |
| 域名年龄 < 30 天 | 高 | 近期注册 |
| 带品牌仿冒的免费 TLS 证书（Let's Encrypt） | 高 | 常见钓鱼模式 |
| URL 短链接 | 中 | 隐藏目标 |
| 非品牌域名上的凭据输入表单 | 严重 | 凭据收割 |
| JavaScript 混淆 | 高 | 规避技术 |
| 多次重定向 | 中 | 链式混淆 |
| Data URI 方案 | 高 | 内联内容，难以追踪 |
