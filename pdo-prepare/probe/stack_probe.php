<?php
/**
 * 探测三：标识符拼接 + 多语句，ATTR_EMULATE_PREPARES 开关是否决定成败。
 * 预期：emulate=true 走本地拼 SQL + COM_QUERY，多语句可执行；
 *       emulate=false 走 COM_STMT_PREPARE，MySQL 协议层拒绝多语句。
 *
 * 坑：多语句执行后第一条结果集还挂着，同连接再查会报 2014 pending result sets。
 *     所以副产物一律用独立连接查。
 */
function connect(bool $emulate): PDO
{
    return new PDO('mysql:host=127.0.0.1;dbname=pdolab;charset=utf8mb4', 'root', 'root123', [
        PDO::ATTR_ERRMODE                => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES       => $emulate,
        PDO::MYSQL_ATTR_MULTI_STATEMENTS => true,
    ]);
}

function reset_name(): void
{
    connect(true)->exec("UPDATE users SET name='bob' WHERE id=2");
}

function side_effect(): string
{
    return connect(true)->query('SELECT name FROM users WHERE id=2')->fetchColumn();
}

$payload = "name; UPDATE users SET name='pwned' WHERE id=2-- ";

foreach ([true, false] as $emulate) {
    reset_name();
    $pdo = connect($emulate);
    $sql = "SELECT id,name FROM users ORDER BY $payload";
    try {
        $stmt = $pdo->prepare($sql);
        $stmt->execute();
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        printf("emulate=%-5s execute OK, rows=%d\n", var_export($emulate, true), count($rows));
    } catch (Throwable $e) {
        printf("emulate=%-5s EXCEPTION: %s\n", var_export($emulate, true), $e->getMessage());
    }
    printf("  side_effect: id=2 name=%s\n", side_effect());
}
