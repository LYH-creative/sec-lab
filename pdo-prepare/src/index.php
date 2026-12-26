<?php
require __DIR__ . '/common.php';

$body = <<<HTML
<h1>PDO 预处理失效靶场</h1>
<p class="sub">三关共用一条 payload，用数据库副产物（id=2 的 name）判断成败，不看页面说了什么。</p>

<h2>关卡</h2>
<div class="cards">
  <a class="card" href="l1.php">
    <strong>L1 · 标识符拼接</strong>
    <span>emulate=true + 多语句，ORDER BY 直接拼用户输入。预期：UPDATE 执行，id=2 变 pwned。</span>
  </a>
  <a class="card" href="l2.php">
    <strong>L2 · 只切开关</strong>
    <span>代码和 L1 逐字相同，只把 emulate 改成 false。预期：1064 语法错误，id=2 保持 bob。</span>
  </a>
  <a class="card" href="l3.php">
    <strong>L3 · 白名单修复</strong>
    <span>开关和 L1 一样，只给标识符加白名单。预期：payload 被降级成 id，id=2 保持 bob。</span>
  </a>
</div>

<h2>手工打一遍</h2>
<p>先 <a href="reset.php">清零</a>，然后复制这条 payload 粘到 L1 的输入框：</p>
<pre class="sql">name; UPDATE users SET name='pwned' WHERE id=2-- </pre>
<p>刷新本页看快照是否变成 <code>pwned</code>；再清零，同一 payload 打 L2 / L3，快照应始终是 <code>bob</code>。</p>

<h2>两个开关的分工</h2>
<ul>
  <li><code>ATTR_EMULATE_PREPARES=true</code>：PDO 在 PHP 侧拼好整条 SQL，用 COM_QUERY 发给服务端。</li>
  <li><code>ATTR_EMULATE_PREPARES=false</code>：SQL 模板与参数分开走 COM_STMT_PREPARE / EXECUTE，协议层只收一条语句。</li>
  <li><code>MYSQL_ATTR_MULTI_STATEMENTS=true</code>：允许一次发多条语句（三关都开着，保证 L1/L2 只有一个变量）。</li>
</ul>
HTML;

page('', 'PDO 预处理失效靶场', $body);
