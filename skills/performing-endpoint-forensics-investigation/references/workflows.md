# 工作流程

## 工作流程 1：终端取证调查（Endpoint Forensic Investigation）

```
【事件检测 / 调查授权】
    │
    ▼
【证据保全（按易失性顺序）】
    │
    ├── 1. 捕获内存（WinPMEM/FTK Imager）
    ├── 2. 捕获易失性数据（进程、网络、用户）
    ├── 3. 创建取证磁盘镜像（E01/dd）
    ├── 4. 对所有证据计算哈希，记录监管链（chain of custody）
    │
    ▼
【分析阶段】
    │
    ├── 内存分析（Volatility 3）
    ├── 制品解析（KAPE + EZ tools）
    ├── 时间线重建（plaso）
    ├── 恶意软件分析（如发现样本）
    │
    ▼
【关联发现项】
    │
    ├── 确定初始访问向量
    ├── 记录持久化（persistence）机制
    ├── 确定入侵范围
    │
    ▼
【生成 IOC 和报告】
    │
    ▼
【移交修复团队】
```

## 工作流程 2：内存分析（Memory Analysis）

```
【已获取内存转储】
    │
    ▼
【识别操作系统配置：vol windows.info】
    │
    ▼
【进程分析：pslist → pstree → psscan】
    │
    ├── 发现隐藏进程 ──► 【使用 malfind、dlllist 分析】
    │
    ▼
【网络分析：netscan】
    │
    ├── 可疑连接 ──► 【提取 IOC（IP、域名）】
    │
    ▼
【注入检测：malfind】
    │
    ├── 发现注入代码 ──► 【转储并使用 YARA 分析】
    │
    ▼
【凭据分析：hashdump、lsadump】
    │
    ▼
【记录所有发现项，附截图和哈希值】
```
