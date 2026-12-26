-- 第 2 关：打开 xp_cmdshell
-- 前提：当前登录在 sysadmin 角色（sp_configure 改高级选项和 xp_cmdshell 都要）
EXEC sp_configure 'show advanced options', 1;
RECONFIGURE;
EXEC sp_configure 'xp_cmdshell', 1;
RECONFIGURE;
-- 回读确认 run_value = 1
EXEC sp_configure 'xp_cmdshell';
