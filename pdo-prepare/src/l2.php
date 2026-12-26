<?php
require __DIR__ . '/common.php';

/**
 * L2 · 与 L1 逐字相同，只把 ATTR_EMULATE_PREPARES 从 true 改成 false。
 *
 * 这一格是严格单变量对照：
 *   L1：SQL 模板在本地拼完，用 COM_QUERY 发出，MariaDB 看到两条语句 → UPDATE 执行
 *   L2：SQL 模板走 COM_STMT_PREPARE，MySQL 预处理协议只收一条语句 → 1064 语法错误
 *
 * 注意 prepare() 在这里仍然救不了标识符 —— 挡住注入的是"多语句进不了预处理协议"，
 * 不是参数绑定起了作用。这个区分是理解 PDO 失效边界的关键。
 */
$order = $_GET['order'] ?? 'id';
$sql   = 'SELECT id,name,role FROM users ORDER BY ' . $order;

$err      = '';
$resulted = [];
try {
    $pdo  = connect_db(false);
    $stmt = $pdo->prepare($sql);
    $stmt->execute();
    $resulted = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $stmt->closeCursor();
} catch (Throwable $e) {
    $err = $e->getMessage();
}

$sqlHtml   = h($sql);
$orderHtml = h($order);
$errHtml   = $err === '' ? '<span class="tag ok">无异常</span>' : '<pre class="err">' . h($err) . '</pre>';
$rowsHtml  = '';
foreach ($resulted as $r) {
    $rowsHtml .= '<tr><td>' . h($r['id']) . '</td><td>' . h($r['name'])
              . '</td><td>' . h($r['role']) . '</td></tr>';
}

$body = <<<HTML
<h1>L2 · 只切 emulate 开关 <span class="tag ok">emulate=false</span></h1>
<p class="sub">代码和 L1 一模一样，只有 ATTR_EMULATE_PREPARES 变成 false。同一 payload，看副产物是否还在。</p>

<form method="get" action="l2.php">
  <label>order 参数</label>
  <div class="row">
    <input name="order" value="{$orderHtml}" autocomplete="off">
    <button type="submit">发送</button>
  </div>
</form>
<p class="hint">手工试：<code>name; UPDATE users SET name='pwned' WHERE id=2-- </code></p>

<h2>真正发给 MariaDB 的 SQL（和 L1 逐字相同）</h2>
<pre class="sql">{$sqlHtml}</pre>

<h2>异常</h2>
{$errHtml}

<h2>这条 SELECT 的返回行</h2>
<table><thead><tr><th>id</th><th>name</th><th>role</th></tr></thead><tbody>{$rowsHtml}</tbody></table>
HTML;

page('l2', 'L2 · 只切 emulate 开关', $body);
