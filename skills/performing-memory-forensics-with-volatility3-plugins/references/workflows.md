# 内存取证（Memory Forensics）工作流程

## 工作流程 1：恶意软件分诊（Malware Triage）
```
【内存转储】 --> 【pslist/psscan】 --> 【malfind】 --> 【dlllist】 --> 【netscan】
                                          |
                                          v
                                  【转储注入代码】 --> 【YARA 扫描】
```

## 工作流程 2：Rootkit 检测
```
【内存转储】 --> 【pslist vs psscan 对比】 --> 【隐藏进程】
                                               |
                                               v
                                      【SSDT Hook 检测】
                                               |
                                               v
                                      【内联 Hook 分析】
```
