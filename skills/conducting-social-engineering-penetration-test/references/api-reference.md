# 社会工程学渗透测试 — API 参考

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| requests | `pip install requests` | GoPhish REST API 客户端 |
| gophish | `pip install gophish` | GoPhish 官方 Python 客户端 |

## GoPhish API 端点

| 方法 | 端点 | 描述 |
|--------|----------|-------------|
| GET | `/api/campaigns/` | 列出所有活动 |
| GET | `/api/campaigns/{id}/results` | 活动结果与指标 |
| POST | `/api/campaigns/` | 创建新活动 |
| POST | `/api/templates/` | 创建邮件模板 |
| POST | `/api/groups/` | 创建目标组 |
| POST | `/api/smtp/` | 创建发送配置 |
| POST | `/api/pages/` | 创建落地页 |

## 活动指标

| 指标 | 计算公式 |
|--------|---------|
| 打开率 | emails_opened / emails_sent x 100 |
| 点击率 | links_clicked / emails_sent x 100 |
| 提交率 | data_submitted / emails_sent x 100 |
| 举报率 | reported / emails_sent x 100 |

## 社会工程学攻击向量

| 向量 | 工具 |
|--------|-------|
| 邮件钓鱼 | GoPhish, King Phisher |
| 电话欺骗（Vishing） | 预设话术脚本、VoIP 工具 |
| 物理渗透 | 门禁卡克隆、尾随跟入 |
| USB 投放 | Rubber Ducky, USB Armory |

## 外部参考资料

- [GoPhish API 文档](https://docs.getgophish.com/api-documentation/)
- [SANS 社会工程学框架](https://www.social-engineer.org/framework/)
- [MITRE ATT&CK 网络钓鱼 T1566](https://attack.mitre.org/techniques/T1566/)
