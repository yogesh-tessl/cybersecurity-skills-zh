# 标准与参考资料 - 使用 LaZagne 进行凭据访问

## MITRE ATT&CK 参考

| 技术 ID | 名称 | 战术 |
|-------------|------|--------|
| T1555 | 从密码存储获取凭据 | 凭据访问 |
| T1555.003 | 从 Web 浏览器获取凭据 | 凭据访问 |
| T1555.004 | Windows 凭据管理器 | 凭据访问 |
| T1552.001 | 文件中的凭据 | 凭据访问 |
| T1552.002 | 注册表中的凭据 | 凭据访问 |
| T1003.004 | LSA 密钥 | 凭据访问 |
| T1539 | 窃取 Web 会话 Cookie | 凭据访问 |

## MITRE ATT&CK 软件条目

- LaZagne：S0349 (https://attack.mitre.org/software/S0349/)

## 官方资源

- LaZagne GitHub：https://github.com/AlessandroZ/LaZagne
- Atomic Red Team T1555：https://atomicredteam.io/credential-access/T1555/
- MITRE T1555：https://attack.mitre.org/techniques/T1555/

## 检测参考

- Windows 事件 5379：凭据管理器凭据被读取
- DPAPI CryptUnprotectData 监控
- Chrome Login Data 文件访问监控
