# 工作流程：Android 应用动态分析

## 工作流程 1：完整 Android 动态评估

```
【部署 Frida Server】 --> 【枚举应用攻击面】 --> 【Hook 敏感方法】
                                                            |
                                             +--------------+--------------+
                                             |              |              |
                                      【认证 Hook】   【加密 Hook】  【网络 Hook】
                                      【登录流程】   【加密操作】    【API 调用】
                                      【令牌管理】   【密钥生成】   【URL 请求】
                                             |              |              |
                                             +--------------+--------------+
                                                            |
                                                     【Root 检测测试】
                                                     【篡改检测测试】
                                                     【调试检测测试】
                                                            |
                                                     【内存/堆分析】
                                                     【提取运行时敏感信息】
                                                            |
                                                     【记录发现项】
```

## 工作流程 2：保护绕过流水线（Protection Bypass Pipeline）

```
【应用拒绝运行】 --> 【识别保护机制】
                               |
              +----------------+----------------+
              |                |                |
       【Root 检测】  【Frida 检测】  【模拟器检测】
              |                |                |
       【文件检查？】   【端口扫描？】    【Build.prop？】
       【su 二进制？】  【内存扫描？】   【IMEI 检查？】
       【RootBeer？】   【进程名？】    【传感器数据？】
              |                |                |
       【绕过脚本】  【自定义 Frida】  【属性覆盖】
              |                |                |
              +----------------+----------------+
                               |
                        【验证绕过成功】
                        【继续评估】
```

## 决策矩阵：Hook 策略

| 场景 | 工具 | 方法 |
|----------|------|----------|
| 快速侦察 | Objection | `android hooking watch class` |
| 特定方法分析 | Frida 脚本 | 自定义 JavaScript Hook |
| 加密算法发现 | frida-trace | 自动追踪 javax.crypto.* |
| 内存取证（memory forensics） | Objection | `memory search` / `memory dump` |
| IPC 测试 | Drozer | 基于模块的组件测试 |
| 网络分析 | Frida + Burp | Hook + 代理组合 |
