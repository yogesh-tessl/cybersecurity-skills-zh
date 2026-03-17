# 工作流程 - 使用 Eric Zimmerman 工具（EZ Tools）进行 Windows 取证分析

## 工作流程 1：完整分诊收集与处理

```
步骤 1：以只读方式挂载取证镜像（E:）
    |
步骤 2：使用 KapeTriage 目标运行 KAPE
    |-- 收集：$MFT、$J、注册表、事件日志、Prefetch、LNK、跳转列表
    |
步骤 3：使用 !EZParser 模块运行 KAPE
    |-- 使用相应的 EZ Tools 处理所有收集的取证制品
    |
步骤 4：在 Timeline Explorer 中打开 CSV 输出
    |-- 按时间戳排序，按制品类型筛选
    |
步骤 5：构建调查时间线
    |-- 交叉比对 MFT、事件日志、Prefetch、注册表
    |
步骤 6：记录调查结果并导出过滤后的结果
```

## 工作流程 2：时间戳篡改（Timestomping）检测

```
步骤 1：使用 MFTECmd 解析 $MFT
    |
步骤 2：在 Timeline Explorer 中打开 MFT CSV
    |
步骤 3：比较 $SI 时间戳（Created0x10）与 $FN 时间戳（Created0x30）
    |-- 标记 Created0x10 < Created0x30 的条目
    |-- 标记所有四个 $SI 时间戳完全相同的条目
    |
步骤 4：将被标记的文件与 USN 日志条目交叉比对
    |
步骤 5：与事件日志进行关联验证（进程创建、文件访问）
```

## 工作流程 3：程序执行时间线

```
步骤 1：使用 PECmd 解析 Prefetch
    |
步骤 2：使用 AmcacheParser 解析 Amcache.hve
    |
步骤 3：使用 AppCompatCacheParser 解析 ShimCache
    |
步骤 4：使用 RECmd 从 NTUSER.DAT 解析 UserAssist
    |
步骤 5：合并并关联执行时间戳
    |-- Prefetch：运行次数 + 最近 8 次执行时间
    |-- Amcache：首次执行时间 + SHA1 哈希
    |-- ShimCache：最后修改时间（执行指示器）
    |-- UserAssist：GUI 程序执行追踪
    |
步骤 6：在 Timeline Explorer 中构建执行时间线
```

## 工作流程 4：横向移动（Lateral Movement）调查

```
步骤 1：使用 EvtxECmd 解析 Security.evtx
    |-- 筛选事件 ID 4624（登录类型 3、10）
    |-- 筛选事件 ID 4625（登录失败）
    |
步骤 2：解析终端服务事件日志
    |-- Microsoft-Windows-TerminalServices-LocalSessionManager
    |-- Microsoft-Windows-TerminalServices-RDPClient
    |
步骤 3：与注册表 RDP MRU 条目关联
    |-- NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers
    |
步骤 4：分析 LNK 文件中的网络路径访问
    |
步骤 5：审查事件日志中的计划任务创建记录
    |
步骤 6：绘制跨系统的横向移动路径
```

## 工作流程 5：USB 设备调查

```
步骤 1：使用 RECmd 解析 SYSTEM 注册表项
    |-- SYSTEM\CurrentControlSet\Enum\USBSTOR
    |-- SYSTEM\CurrentControlSet\Enum\USB
    |-- SYSTEM\MountedDevices
    |
步骤 2：使用 RECmd 解析 NTUSER.DAT
    |-- MountPoints2（用户级别的设备关联）
    |
步骤 3：解析 setupapi.dev.log 获取设备安装时间戳
    |
步骤 4：分析引用可移动驱动器盘符的 LNK 文件
    |
步骤 5：检查 Shellbag 记录的 USB 设备上的文件夹浏览历史
    |
步骤 6：与事件日志关联（Microsoft-Windows-Partition/Diagnostic）
```
