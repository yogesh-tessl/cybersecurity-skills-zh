# 工作流程：使用 Objection 进行 iOS 应用安全分析

## 工作流程 1：iOS 运行时安全评估

```
[搭建环境] --> [准备设备] --> [附加 Objection] --> [运行时分析]
     |               |               |                    |
     v               v               v                    v
[安装 Frida]   [越狱设备：启动    [通过 USB 连接]  [数据存储检查]
[安装 Objection] frida-server]  [启动目标应用]   [网络安全]
               [非越狱：Patch IPA]               [认证机制审查]
                                                [二进制保护测试]
                                                        |
                                                        v
                                                [记录发现问题]
                                                [生成报告]
```

## 工作流程 2：SSL Pinning 绕过以拦截流量

```
[配置 Burp 代理] --> [设置设备代理] --> [附加 Objection]
                                              |
                                              v
                                    [ios sslpinning disable]
                                              |
                                              v
                                    [在浏览器/UI 中操作应用]
                                              |
                                              v
                                    [在 Burp 中捕获 HTTPS 流量]
                                    [分析 API 端点]
                                    [测试认证流程]
                                    [检查传输中的敏感数据]
```

## 工作流程 3：Keychain 与数据存储评估

```
[附加 Objection] --> [ios keychain dump] --> [分析 Keychain 条目]
                           |                        |
                           v                        v
                 [ios nsuserdefaults get]   [检查保护类别]
                           |               [识别敏感 token]
                           v               [验证静态加密]
                 [列出应用沙盒文件]
                           |
                           v
                 [sqlite connect *.db]
                 [查询敏感表]
                           |
                           v
                 [memory search "password"]
                 [memory search "token"]
                 [memory search "secret"]
```

## 工作流程 4：越狱检测评估

```
[附加 Objection] --> [ios jailbreak disable] --> [操作应用]
                           |                         |
                           v                  [应用正常运行？]
                 [Hook 检测方法]               /           \
                 [监控文件检查]            [是]           [否]
                 [监控 Cydia URL scheme]    |              |
                           |           [检测已        [存在其他检测
                           v            绕过]          方法]
                 [记录发现的检测                          |
                  方法]                       [深度 Hook：搜索
                 [评估绕过                     自定义检测逻辑]
                  难度]                       [编写 Frida 脚本
                                              进行针对性绕过]
```

## 决策矩阵：测试方法选择

| 设备状态 | IPA 访问 | 方法 |
|-------------|-----------|----------|
| 已越狱 | 不需要 | 直接使用 Frida server + Objection 附加 |
| 未越狱 | 可获取 | 使用 `objection patchipa` 打包 IPA |
| 未越狱 | 无法获取 | 向客户申请 IPA 或使用设备管理 |
| 模拟器 | 不适用 | 受限：在 Corellium 或类似平台上使用 Frida |
