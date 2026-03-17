# API 参考：检测 RDP 暴力破解攻击

## Windows 安全事件 ID

| 事件 ID | 描述 | 关键字段 |
|--------|------|---------|
| 4625 | 登录失败 | TargetUserName、IpAddress、SubStatus、LogonType |
| 4624 | 登录成功 | TargetUserName、IpAddress、LogonType |
| 4776 | NTLM 凭据验证 | TargetUserName、Workstation、Status |
| 4771 | Kerberos 预认证失败 | TargetUserName、IpAddress、Status |

## RDP 登录类型

| 类型 | 名称 | 场景 |
|------|------|------|
| 3 | 网络（Network） | 启用 NLA 的 RDP（预认证阶段） |
| 10 | 远程交互式（RemoteInteractive） | NLA 后的 RDP 会话 |

## 失败子状态码

| 子状态码 | 含义 |
|---------|------|
| 0xC0000064 | 用户不存在 |
| 0xC000006A | 密码错误 |
| 0xC0000234 | 账户已锁定 |
| 0xC0000072 | 账户已禁用 |
| 0xC0000193 | 账户已过期 |
| 0xC0000071 | 密码已过期 |

## python-evtx 库用法

```python
import Evtx.Evtx as evtx

with evtx.Evtx("Security.evtx") as log:
    for record in log.records():
        xml_str = record.xml()
```

安装：`pip install python-evtx lxml`

## wevtutil 导出命令

```bash
# 将安全日志导出为 EVTX
wevtutil epl Security C:\logs\security.evtx

# 查询 RDP 登录失败事件
wevtutil qe Security /q:"*[System[(EventID=4625)] and EventData[Data[@Name='LogonType']='10']]" /f:text

# 统计近期登录失败次数
wevtutil qe Security /q:"*[System[(EventID=4625)]]" /c:100 /rd:true /f:text
```

## 检测阈值

| 模式 | 阈值 | 指示器 |
|------|------|--------|
| 暴力破解 | 15 分钟内 >10 次失败/IP | 单目标凭据猜测 |
| 密码喷洒 | 每 IP >5 个不同用户 | 多用户单密码攻击 |
| 已入侵 | 同 IP 先 4625 后 4624 | 暴力破解成功 |

## 参考资料

- Microsoft 事件 4625：https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625
- Microsoft 事件 4624：https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624
- python-evtx：https://github.com/williballenthin/python-evtx
- LogonTracer：https://github.com/JPCERTCC/LogonTracer
