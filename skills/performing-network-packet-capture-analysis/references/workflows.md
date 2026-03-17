# 工作流程 - 数据包捕获分析（Packet Capture Analysis）

## 工作流程：PCAP 取证调查
```
在 Wireshark 中打开 PCAP 文件
    |
查看协议层次结构（Statistics > Protocol Hierarchy）
    |
识别主要通信方（Statistics > Endpoints）
    |
过滤可疑协议/端口
    |
提取文件（File > Export Objects）
    |
分析 DNS 以发现 C2 域名
    |
检测信标（beaconing）规律
    |
从明文协议中提取凭据
    |
生成调查报告
```
