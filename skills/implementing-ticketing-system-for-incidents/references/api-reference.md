# API 参考：为安全事件实施工单系统

## 依赖库

### requests（HTTP 客户端）
- **安装**：`pip install requests`
- 用于 ServiceNow REST API 和 TheHive API

## ServiceNow REST API

### 事件表（`/api/now/table/incident`）

| 方法 | 端点 | 说明 |
|------|------|------|
| GET | `/table/incident` | 列出/查询事件 |
| POST | `/table/incident` | 创建新事件 |
| PATCH | `/table/incident/{sys_id}` | 更新事件 |
| DELETE | `/table/incident/{sys_id}` | 删除事件 |

### 关键事件字段

| 字段 | 说明 |
|------|------|
| `short_description` | 事件标题 |
| `description` | 完整描述 |
| `urgency` | 1（高）、2（中）、3（低） |
| `impact` | 1（高）、2（中）、3（低） |
| `priority` | 由紧迫性 + 影响自动计算 |
| `state` | 1（新建）到 7（已关闭） |
| `assignment_group` | 分配的团队 |
| `work_notes` | 内部分析师备注 |
| `close_code` | 解决分类 |
| `close_notes` | 解决描述 |

### 查询参数
- `sysparm_query` -- 编码查询字符串
- `sysparm_limit` -- 最大返回条数
- `sysparm_fields` -- 逗号分隔的返回字段
- `sysparm_display_value` -- 返回显示值

## TheHive API（v4/v5）

### 案例

| 方法 | 端点 | 说明 |
|------|------|------|
| POST | `/api/case` | 创建案例 |
| GET | `/api/case/{id}` | 获取案例详情 |
| PATCH | `/api/case/{id}` | 更新案例 |
| POST | `/api/case/_search` | 搜索案例 |

### 任务和可观测指标

| 方法 | 端点 | 说明 |
|------|------|------|
| POST | `/api/case/{id}/task` | 向案例添加任务 |
| POST | `/api/case/{id}/artifact` | 添加可观测指标/IOC |

### 严重程度级别
- 1：低，2：中，3：高，4：严重

### TLP 级别
- 0：白色，1：绿色，2：琥珀色，3：红色

## SLA 目标参考
- P1（严重）：响应 15 分钟，解决 4 小时
- P2（高）：响应 30 分钟，解决 8 小时
- P3（中）：响应 4 小时，解决 24 小时
- P4（低）：响应 8 小时，解决 72 小时

## 外部参考
- ServiceNow REST API：https://developer.servicenow.com/dev.do#!/reference/api/
- TheHive API：https://docs.strangebee.com/thehive/api-docs/
- Jira Service Management：https://developer.atlassian.com/cloud/jira/service-desk/rest/
- NIST 事件处理：https://csrc.nist.gov/pubs/sp/800/61/r2/final
