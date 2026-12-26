-- 第 1 关：先看自己是谁、权限多大、xp_cmdshell 现在开没开
SELECT @@VERSION AS version;
SELECT SUSER_SNAME() AS login_name, IS_SRVROLEMEMBER('sysadmin') AS is_sysadmin;
SELECT name FROM sys.databases;
EXEC sp_configure 'show advanced options';
EXEC sp_configure 'xp_cmdshell';
