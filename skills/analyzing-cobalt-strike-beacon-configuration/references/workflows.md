# Cobalt Strike Beacon 分析工作流程

## 工作流程 1：PE 文件配置提取

```
[可疑 PE] --> [若有加壳则脱壳] --> [定位 .data 节] --> [XOR 解密]
                                                              |
                                                              v
                                                      [解析 TLV 配置]
                                                              |
                                                              v
                                                  [提取 C2 失陷指标（IOC）]
```

### 步骤：
1. **分诊（Triage）**：通过 YARA 或 AV 检测识别文件是否为潜在 Cobalt Strike Beacon
2. **脱壳（Unpacking）**：若有加壳，使用适当工具脱壳（UPX、自定义解包器）
3. **节分析（Section Analysis）**：定位包含 XOR 加密 Beacon 代码的 .data 节
4. **XOR 密钥发现**：尝试已知密钥（0x2e、0x69）或暴力破解 4 字节密钥
5. **配置解析（Config Parsing）**：解析解密后的 TLV 条目以获取 C2 和运营参数
6. **IOC 提取**：提取域名、IP、URI、User-Agent、水印（Watermark）

## 工作流程 2：内存转储 Beacon 提取

```
[内存转储] --> [Volatility3 malfind] --> [转储注入区域] --> [解析配置]
                                                                  |
                                                                  v
                                                         [C2 基础设施映射]
```

### 步骤：
1. **采集（Acquisition）**：从受入侵系统捕获内存转储
2. **进程扫描（Process Scan）**：使用 Volatility3 识别可疑进程
3. **注入检测（Injection Detection）**：使用 malfind 查找 RWX 内存区域
4. **区域提取（Region Extraction）**：将注入的内存区域转储到文件
5. **配置搜索（Config Search）**：在转储中扫描 Beacon 配置签名
6. **基础设施映射（Infrastructure Mapping）**：将提取的 C2 与网络日志关联

## 工作流程 3：水印（Watermark）溯源归因

```
[多个 Beacon 样本] --> [提取水印] --> [按水印聚类] --> [溯源归因]
                                                              |
                                                              v
                                                    [攻击活动关联]
```

### 步骤：
1. **收集（Collection）**：从事件或威胁情报源获取 Beacon 样本
2. **水印提取（Watermark Extraction）**：从每个样本中提取水印值
3. **数据库查询（Database Lookup）**：在已知数据库中核查水印
4. **聚类（Clustering）**：将共享相同水印的 Beacon 归为一组
5. **基础设施重叠（Infrastructure Overlap）**：关联同一集群中的 C2 基础设施
6. **归因评估（Attribution Assessment）**：链接到已知威胁行为者或破解授权

## 工作流程 4：C2 流量检测

```
[Beacon 配置] --> [提取 C2 Profile] --> [生成签名] --> [部署到 NIDS]
                                                              |
                                                              v
                                                   [监控网络流量]
```

### 步骤：
1. **Profile 提取（Profile Extraction）**：从 Beacon 配置解析 Malleable C2 Profile
2. **模式识别（Pattern Identification）**：识别唯一的 HTTP 头、URI 和编码方式
3. **签名创建（Signature Creation）**：编写匹配 C2 模式的 Suricata/Snort 规则
4. **部署（Deployment）**：将签名部署到网络检测基础设施
5. **验证（Validation）**：针对捕获的 Beacon 流量测试签名
6. **监控（Monitoring）**：对匹配网络流量告警以发现活跃 Beacon
