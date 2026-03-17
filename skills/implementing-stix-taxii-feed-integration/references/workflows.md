# STIX/TAXII Feed 集成工作流程

## 工作流程 1：TAXII Feed 消费

```
[TAXII 发现] --> [API 根枚举] --> [集合选择] --> [对象轮询]
                                                        |
                                                        v
                                            [STIX 解析] --> [IOC 提取]
                                                                  |
                                                                  v
                                                        [SIEM/TIP 摄入]
```

### 步骤：
1. **发现**：查询 TAXII 服务器发现端点获取可用 API 根
2. **根枚举**：列出可用 API 根及其支持的功能
3. **集合列举**：枚举具有读/写权限的集合
4. **增量轮询**：使用 added_after 时间戳过滤获取新对象
5. **STIX 解析**：将 JSON 反序列化为类型化 STIX 对象
6. **IOC 提取**：提取指标、可观测对象和关系
7. **平台摄入**：推送到 SIEM、MISP 或 OpenCTI

## 工作流程 2：STIX Bundle 生产

```
[IOC 来源] --> [规范化] --> [STIX 对象创建] --> [Bundle 组装]
                                                        |
                                                        v
                                              [TAXII 发布]
```

### 步骤：
1. **来源收集**：从内部分析、Feed、事件响应中收集 IOC
2. **规范化**：标准化 IOC 格式并删除重复项
3. **对象创建**：创建 STIX 指标、可观测对象和关系
4. **TLP 标记**：应用适当的 TLP 标记定义
5. **Bundle 组装**：将对象打包成 STIX 2.1 Bundle
6. **TAXII 推送**：将 Bundle POST 到可写 TAXII 集合

## 工作流程 3：多 Feed 聚合

```
[TAXII Feed A] --+
                  |--> [去重] --> [关联] --> [统一存储]
[TAXII Feed B] --+                                |
                  |                                v
[STIX 文件 C] ---+                      [仪表盘/告警]
```

### 步骤：
1. **Feed 注册**：配置多个 TAXII 和基于文件的 STIX 来源
2. **并行轮询**：并发轮询所有 Feed 并进行速率限制
3. **去重**：通过 STIX ID 和 modified 时间戳删除重复对象
4. **关联**：通过关系链接跨 Feed 的相关对象
5. **统一存储**：存储到 MemoryStore、FileSystemStore 或数据库支持的存储
6. **输出**：为下游消费者生成告警、仪表盘或导出
