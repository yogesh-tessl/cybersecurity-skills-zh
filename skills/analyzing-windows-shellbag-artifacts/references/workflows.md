# 工作流程 - ShellBag 分析

## 工作流程 1：文件夹访问调查

```
从证据中提取 NTUSER.DAT 和 UsrClass.dat
    |
使用 SBECmd 解析为 CSV
    |
在 Timeline Explorer 中打开
    |
按路径模式过滤（USB 驱动器、网络共享）
    |
与 MFT 和 LNK 文件时间戳进行关联
    |
记录文件夹访问时间线
```
