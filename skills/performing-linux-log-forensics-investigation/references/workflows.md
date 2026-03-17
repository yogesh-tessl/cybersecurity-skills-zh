# 工作流程 - Linux 日志取证调查

## 工作流程 1：认证调查
```
收集 /var/log/auth.log 及其轮转副本
    |
解析成功和失败的 SSH 登录记录
    |
识别暴力破解来源（每个 IP 失败次数 > 10 次）
    |
追踪用户执行的 sudo 命令
    |
检测账户创建/修改事件
    |
与 wtmp/btmp 登录记录进行关联
```

## 工作流程 2：完整系统时间线
```
收集 /var/log/ 下的所有日志
    |
导出 systemd 日志（journalctl --output=json）
    |
解析 audit.log 中的安全事件
    |
合并为统一时间线
    |
识别未授权访问和持久化（persistence）行为
```
