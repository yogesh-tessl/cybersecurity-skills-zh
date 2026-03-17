# 工作流程 - BloodHound CE 内部侦察

## 完整侦察工作流程

```
1. 部署
   ├── 拉取 BloodHound CE Docker 镜像
   ├── 使用 docker compose up -d 启动服务
   ├── 访问 Web UI 并设置管理员密码
   └── 验证 API 连通性

2. 数据收集
   ├── 选择收集器：SharpHound v2（Windows）或 BloodHound.py（Linux）
   ├── 使用 All 收集方式进行全面数据收集
   ├── 循环运行 Session 收集以映射用户
   ├── 从所有可达域收集数据
   └── 将 ZIP 数据传出到分析工作站

3. 导入与设置
   ├── 通过 BloodHound CE Web 界面上传 ZIP 文件
   ├── 等待数据处理完成
   ├── 标记已拥有/已入侵的主体
   └── 设置高价值目标

4. 分析
   ├── 运行内置攻击路径查询
   ├── 执行自定义 Cypher 查询
   ├── 识别 ACL 滥用机会
   ├── 映射委派（Delegation）配置
   ├── 查找 Kerberoastable / AS-REP Roastable 账户
   └── 发现 GPO 修改路径

5. 攻击规划
   ├── 按跳数和隐蔽性对路径排优先级
   ├── 识别每一跳所需工具
   ├── 为每种技术规划 OPSEC
   └── 记录执行计划

6. 报告
   ├── 导出图形可视化
   ├── 生成路径摘要
   ├── 用证据记录所有发现
   └── 提供修复建议
```

## 隐蔽收集工作流程

```
低噪声收集：
  1. DCOnly 模式：仅通过 LDAP 查询域控制器
     SharpHound.exe -c DCOnly

  2. 目标收集：特定容器/OU
     SharpHound.exe -c All --searchbase "OU=Servers,DC=domain,DC=local"

  3. 会话循环：随时间进行被动会话枚举
     SharpHound.exe -c Session --loop --loopduration 04:00:00 --loopinterval 00:05:00
```
