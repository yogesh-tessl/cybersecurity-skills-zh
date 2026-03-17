# API 参考：取证调查日志分析

## python-evtx 库

```python
import Evtx.Evtx as evtx
with evtx.Evtx("Security.evtx") as log:
    for record in log.records():
        print(record.xml())
```

## 关键 Windows 安全事件 ID

| 事件 ID | 描述 | 取证价值 |
|---------|------|---------|
| 4624 | 成功登录 | 追踪认证模式 |
| 4625 | 登录失败 | 暴力破解检测 |
| 4648 | 显式凭据 | 横向移动指标 |
| 4688 | 进程创建 | 命令执行时间线 |
| 4697 | 服务已安装 | 持久化机制 |
| 4698 | 计划任务已创建 | 持久化机制 |
| 1102 | 审计日志已清除 | 反取证检测 |

## Syslog 解析

| 日志文件 | 内容 | 关键事件 |
|---------|------|---------|
| `/var/log/auth.log` | SSH、sudo、su | SSH 登录失败/成功、权限提升 |
| `/var/log/syslog` | 通用系统信息 | 服务事件、内核消息 |
| `/var/log/audit/audit.log` | auditd | 文件访问、命令执行 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `python-evtx` | >=0.7 | Windows EVTX 事件日志解析 |
| `csv` | 标准库 | 日志数据导出和规范化 |
| `re` | 标准库 | Syslog 和访问日志解析 |

## CLI 工具

| 工具 | 命令 | 描述 |
|------|------|------|
| evtxexport | `evtxexport Security.evtx` | 将 EVTX 导出为文本 |
| Chainsaw | `chainsaw hunt <evtx_dir> -s sigma/` | 基于 Sigma 的 EVTX 分析 |
| Hayabusa | `hayabusa csv-timeline -d <evtx_dir>` | 快速 EVTX 时间线生成器 |

## 参考资料

- python-evtx: https://github.com/williballenthin/python-evtx
- Chainsaw: https://github.com/WithSecureLabs/chainsaw
- Hayabusa: https://github.com/Yamato-Security/hayabusa
- Sigma 规则: https://github.com/SigmaHQ/sigma
