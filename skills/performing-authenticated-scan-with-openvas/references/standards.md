# 标准与参考资料 - 使用 OpenVAS 进行认证扫描

## 主要标准

### NIST SP 800-115
- **标题**：信息安全测试与评估技术指南
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-115/final
- **相关性**：定义漏洞扫描方法论，包括有凭据与无凭据的扫描方式

### NIST SP 800-53 Rev 5 - RA-5
- **标题**：漏洞监控与扫描
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final
- **要求**：组织必须使用认证和未认证两种方式对信息系统和托管应用程序进行漏洞扫描

### CIS Controls v8 - 控制项 7
- **标题**：持续漏洞管理
- **URL**：https://www.cisecurity.org/controls/continuous-vulnerability-management
- **子控制项**：
  - 7.1：建立并维护漏洞管理流程
  - 7.4：使用代理或凭据扫描进行认证漏洞扫描
  - 7.5：每季度对内部企业资产执行自动化漏洞扫描

### PCI DSS v4.0 - 要求 11.3
- **标题**：定期识别、优先处理和解决外部及内部漏洞
- **要求**：内部漏洞扫描必须至少每季度执行一次，且在任何重大变更后执行；认证扫描是全面评估的必要条件

## OpenVAS/GVM 技术参考

### Greenbone 社区版
- **URL**：https://greenbone.github.io/docs/latest/
- **组件**：gvmd（管理器）、openvas-scanner、gsad（Web 界面）、ospd-openvas
- **漏洞库**：Greenbone 社区版漏洞库，包含 18 万+ NVT 检查项

### GVM 架构
- **扫描器**：openvas-scanner 执行实际漏洞测试
- **管理器**：gvmd 管理扫描任务、凭据、目标和结果
- **Web 界面**：Greenbone Security Assistant（GSA）提供基于浏览器的管理
- **数据库**：PostgreSQL 存储配置和结果
- **缓存**：Redis 提供高速 NVT 元数据缓存

### python-gvm 库
- **URL**：https://github.com/greenbone/python-gvm
- **PyPI**：https://pypi.org/project/python-gvm/
- **文档**：https://python-gvm.readthedocs.io/

### GMP 协议
- **标题**：Greenbone 管理协议（Greenbone Management Protocol）
- **URL**：https://docs.greenbone.net/API/GMP/gmp-22.04.html
- **用途**：基于 XML 的协议，用于以编程方式与 gvmd 交互

## 合规映射

| 框架 | 控制项 | 认证扫描要求 |
|-----------|---------|-------------------------------|
| NIST 800-53 | RA-5 | 主机级评估的凭据扫描 |
| PCI DSS 4.0 | 11.3.1 | 内部漏洞扫描，每季度执行 |
| CIS Controls v8 | 7.4 | 认证漏洞扫描 |
| ISO 27001 | A.8.8 | 技术漏洞管理 |
| HIPAA | 164.312(a)(1) | 技术保障措施评估 |
| SOC 2 | CC7.1 | 漏洞识别与修复 |
