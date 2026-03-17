# RBAC 优化角色挖掘 - 标准参考

## RBAC 标准

### ANSI/INCITS 359-2012 - 核心 RBAC
- 定义用户（User）、角色（Role）、权限（Permission）、会话（Session）抽象
- 角色分配：用户被分配到角色
- 权限分配：权限被分配到角色
- 角色层级：高级角色继承低级角色的权限
- 职责分离（Separation of Duty）约束（静态和动态）

### NIST RBAC 模型（SP 800-162）
- 核心 RBAC：基本用户-角色和角色-权限映射
- 层级 RBAC：角色继承关系
- 受约束 RBAC：静态和动态职责分离
- 对称 RBAC：以用户为中心和以权限为中心的组合视图

## 身份治理标准

### ISO 27001:2022 - A.5.15 访问控制
- 基于业务和安全要求的访问控制策略
- 角色由工作职能决定
- 定期审查访问权限
- 权限变更的正式授权

### NIST SP 800-53 Rev 5
- AC-2：账户管理
- AC-3：访问执行
- AC-5：职责分离
- AC-6：最小权限
- AC-16：安全和隐私属性
- AC-24：访问控制决策

## 角色挖掘研究

### 关键算法
- **RoleMiner（Vaidya et al., 2007）**：最小化 WSC 的迭代角色挖掘
- **CompleteMiner / FastMiner（Vaidya et al., 2006）**：完整与近似算法
- **ORCA（Schlegelmilch & Steffens, 2005）**：基于聚类的方法
- **图优化（Lu et al., 2008）**：基于图的角色挖掘

### 质量指标
- 加权结构复杂度（Weighted Structural Complexity）：min(|UA| + |PA| + |Roles|)
- 布尔矩阵分解（Boolean Matrix Decomposition）误差
- 挖掘角色与原始访问的 Jaccard 相似度
- 角色覆盖百分比
