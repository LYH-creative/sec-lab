-- 靶场数据：id=2 的 name 是唯一判据位。
-- PoC 每格前会把 'pwned' 重置回 'bob'，所以判据只看副产物，不看响应里的字。
CREATE TABLE IF NOT EXISTS users (
    id   INT PRIMARY KEY,
    name VARCHAR(64) NOT NULL,
    role VARCHAR(32) NOT NULL
);

DELETE FROM users;
INSERT INTO users (id, name, role) VALUES
    (1, 'alice', 'user'),
    (2, 'bob',   'user'),
    (3, 'carol', 'admin');
