-- =============================================================================
--  L1 SQL 注入的靶标数据
-- =============================================================================
--  MySQL 8 的 docker-entrypoint 会自动执行 docker-entrypoint-initdb.d 下
--  的 .sql。用户名 lab / lab123 由 MYSQL_USER / MYSQL_PASSWORD 创建。
-- =============================================================================

CREATE TABLE IF NOT EXISTS users (
    id       INT AUTO_INCREMENT PRIMARY KEY,
    name     VARCHAR(64)  NOT NULL,
    username VARCHAR(64)  NOT NULL,
    password VARCHAR(64)  NOT NULL,
    secret   VARCHAR(128) NOT NULL
) DEFAULT CHARSET=utf8mb4;

INSERT INTO users (name, username, password, secret) VALUES
    ('alice', 'alice', 'p@ssw0rd',  'SECLAB{SQL1_JDBC_CONCAT_PWNED}'),
    ('bob',   'bob',   'letmein',   'unused_decoy_1'),
    ('carol', 'carol', '123456',    'unused_decoy_2');
