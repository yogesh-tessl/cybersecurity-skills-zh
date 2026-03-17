# 工作流程——LNK 和 Jump List 分析

## 工作流程 1：用户文件访问调查
```
从 Recent 目录收集 LNK 文件
    |
使用 LECmd 解析为 CSV
    |
按目标路径过滤特定文件/位置
    |
提取时间戳、卷序列号、NetBIOS 名称
    |
与 MFT 和事件日志时间戳交叉比对
    |
记录文件访问时间线
```

## 工作流程 2：Jump List 应用程序活动
```
收集 AutomaticDestinations 和 CustomDestinations
    |
使用 JLECmd 解析为 CSV
    |
将 AppID 哈希映射到应用程序
    |
提取每个应用程序的嵌入 LNK 条目
    |
构建按应用程序的文件访问时间线
    |
识别可移动媒体和网络路径
```

## 工作流程 3：可移动媒体使用情况
```
过滤 LNK 文件中的驱动器盘符（E:、F:、G:）
    |
提取卷序列号
    |
与 SYSTEM 注册表 USBSTOR 条目匹配
    |
识别访问的具体 USB 设备
    |
构建用户-设备-文件时间线
```
