<?php
require __DIR__ . '/common.php';

/**
 * L1 · 标识符拼接（漏洞版）
 *
 * $order 落在 ORDER BY 后面，是 SQL 标识符，不是"值"。
 * prepare() 只能保护占位符位置的值（:name 那种），
 * 已经拼进 SQL 字符串的 $order 完全不受保护 —— 这就是"PDO 失效"的第一层。
 *
 * 第二层是开关：emulate=true 时 PDO 在本地把整条 SQL 拼好，用 COM_QUERY
 * 一次性发给 MariaDB；MULTI_STATEMENTS=true 时第二条 UPDATE 会被一起执行。
 * 副产物：id=2 的 name 变成 pwned。
 */
$order = $_GET['order'] ?? 'id';
$sql   = 'SELECT id,name,role FROM users ORDER BY ' . $order;

$err      = '';
$resulted = [];
try {
    $pdo  = connect_db(true);
    $stmt = $pdo->prepare($sql);          // prepare 救不了标识符
    $stmt->execute();
    $resulted = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $stmt->closeCursor();                 // 多语句执行后必须关，否则同连接再查报 2014
} catch (Throwable $e) {
    $err = $e->getMessage();
}

$sqlHtml    = h($sql);
$orderHtml  = h($order);
$errHtml    = $err === '' ? '<span class="tag ok">无异常</span>' : '<pre class="err">' . h($err) . '</pre>';
$rowsHtml   = '';
foreach ($resulted as $r) {
    $rowsHtml .= '<tr><td>' . h($r['id']) . '</td><td>' . h($r['name'])
              . '</td><td>' . h($r['role']) . '</td></tr>';
}

$body = <<<HTML
<h1>L1 · 标识符拼接 <span class="tag warn">emulate=true</span></h1>
<p class="sub">prepare() 只保护值，不保护已经拼进 SQL 的标识符。开模拟预处理 + 多语句，第二条语句会真的执行。</p>

<form method="get" action="l1.php">
  <label>order 参数</label>
  <div class="row">
    <input name="order" value="{$orderHtml}" autocomplete="off">
    <button type="submit">发送</button>
  </div>
</form>
<p class="hint">手工试：<code>name; UPDATE users SET name='pwned' WHERE id=2-- </code></p>

<h2>真正发给 MariaDB 的 SQL</h2>
<pre class="sql">{$sqlHtml}</pre>

<h2>异常</h2>
{$errHtml}

<h2>这条 SELECT 的返回行</h2>
<table><thead><tr><th>id</th><th>name</th><th>role</th></tr></thead><tbody>{$rowsHtml}</tbody></table>
HTML;

page('l1', 'L1 · 标识符拼接', $body);
