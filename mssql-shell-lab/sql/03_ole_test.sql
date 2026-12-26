-- 第 4 关（反证）：在 Linux 版 SQL Server 上试 OLE Automation
-- 预期：报 15392，该选项在当前平台不受支持（OLE 依赖 Windows COM 运行时）
-- 这是本靶场的证伪对照：不是所有"Windows 上拿 shell 的组件"在 Linux 容器里都能照搬
EXEC sp_configure 'show advanced options', 1;
RECONFIGURE;
EXEC sp_configure 'Ole Automation Procedures', 1;
RECONFIGURE;
