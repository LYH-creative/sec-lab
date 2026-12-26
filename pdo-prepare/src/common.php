<?php
/**
 * 公共函数：数据库连接、页面骨架、副产物快照。
 *
 * 两个开关各自管什么，先说清楚：
 *   ATTR_EMULATE_PREPARES = true
 *       PDO 在 PHP 侧把参数 quote 后拼成完整 SQL，再用 COM_QUERY 一次性发给服务端。
 *       好处是兼容性强；代价是"整条 SQL"里已经拼进去的东西不受预处理保护。
 *   ATTR_EMULATE_PREPARES = false
 *       SQL 模板和参数分开走 COM_STMT_PREPARE / COM_STMT_EXECUTE。
 *       MySQL 的预处理协议只接受一条语句，多语句在协议层就被拒。
 *
 *   MYSQL_ATTR_MULTI_STATEMENTS = true 允许一次发多条语句（三关都开着，
 *       这样 L1 与 L2 之间才只有 emulate 一个变量）。
 */

function h($s): string
{
    return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
}

/** 按开关建连接。host 写 compose 的 service 名，不写 127.0.0.1。 */
function connect_db(bool $emulate): PDO
{
    return new PDO(
        'mysql:host=db;dbname=pdolab;charset=utf8mb4',
        'root',
        'root123',
        [
            PDO::ATTR_ERRMODE                => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_EMULATE_PREPARES       => $emulate,
            PDO::MYSQL_ATTR_MULTI_STATEMENTS => true,
        ]
    );
}

/**
 * 副产物查询一律走独立连接。
 *
 * 原因（实测踩过）：多语句执行后第一条 SELECT 的结果集还挂在原连接上，
 * 同连接再发查询会报 "2014 Cannot execute queries while there are pending result sets"。
 * 用新连接既绕开这个限制，也让"判据只看数据库副产物"这件事更干净。
 */
function snapshot(): array
{
    $pdo = connect_db(true);
    return $pdo->query('SELECT id,name,role FROM users ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
}

/** 每格对照前清零，避免上一轮的 pwned 造成假阳性。 */
function reset_target(): void
{
    $pdo = connect_db(true);
    $pdo->exec("UPDATE users SET name='bob' WHERE id=2");
}

/** 页面骨架：三关共用一个导航 */
function page(string $slug, string $title, string $body): void
{
    $levels = [
        'l1' => 'L1 · 标识符拼接',
        'l2' => 'L2 · 只切 emulate 开关',
        'l3' => 'L3 · 白名单修复',
    ];
    $nav = '';
    foreach ($levels as $k => $name) {
        $cls = ($k === $slug) ? 'nav-item active' : 'nav-item';
        $nav .= sprintf('<a class="%s" href="%s.php">%s</a>', $cls, $k, h($name));
    }
    $rows  = snapshot();
    $id2   = '';
    foreach ($rows as $r) {
        if ((int)$r['id'] === 2) {
            $id2 = $r['name'];
        }
    }
    $badge = ($id2 === 'pwned') ? '<span class="tag warn">id=2 已被改写</span>'
                                : '<span class="tag ok">id=2 = bob</span>';
    echo <<<HTML
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{$title} · pdo lab</title>
<link rel="stylesheet" href="style.css">
</head>
<body>
<header class="top">
  <a class="brand" href="index.php">pdo<span>_lab</span></a>
  <nav class="nav">{$nav}</nav>
</header>
<main class="wrap">
{$body}
<h2>当前数据库快照 {$badge}</h2>
<table><thead><tr><th>id</th><th>name</th><th>role</th></tr></thead><tbody>
HTML;
    foreach ($rows as $r) {
        $mark = ((int)$r['id'] === 2 && $r['name'] === 'pwned') ? ' class="hit"' : '';
        echo '<tr' . $mark . '><td>' . h($r['id']) . '</td><td>' . h($r['name'])
           . '</td><td>' . h($r['role']) . '</td></tr>';
    }
    echo <<<HTML
</tbody></table>
<p class="foot">本地靶场 · 仅限授权环境使用 · <a href="reset.php">清零 id=2</a></p>
</main>
</body>
</html>
HTML;
}
