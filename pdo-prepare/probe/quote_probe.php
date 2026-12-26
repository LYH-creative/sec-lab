<?php
/**
 * 一次性探测：确认 PHP 8.1 的 PDO 在 NO_BACKSLASH_ESCAPES 下如何转义。
 * 这一步决定靶场能不能用「同一 payload 只切 ATTR_EMULATE_PREPARES」做单变量对照。
 */
$dsn = 'mysql:host=127.0.0.1;dbname=pdolab;charset=utf8mb4';
$pdo = new PDO($dsn, 'root', 'root123', [
    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_EMULATE_PREPARES   => true,
    PDO::MYSQL_ATTR_MULTI_STATEMENTS => true,
]);
$pdo->exec("SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES'");

$in = "1'; UPDATE users SET name='pwned' WHERE id=1-- ";
echo 'mode  : ' . $pdo->query('SELECT @@session.sql_mode')->fetchColumn() . "\n";
echo 'input : ' . $in . "\n";
echo 'quote : ' . $pdo->quote($in) . "\n";
