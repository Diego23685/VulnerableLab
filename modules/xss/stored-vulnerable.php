<?php
declare(strict_types=1);

require_once __DIR__ . '/../../config/database.php';
require_once __DIR__ . '/../../includes/layout.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (isset($_POST['clear_comments'])) {
        $pdo->exec('TRUNCATE TABLE xss_comments');
    } else {
        $content = (string) ($_POST['content'] ?? '');
        if ($content !== '') {
            $stmt = $pdo->prepare('INSERT INTO xss_comments (content) VALUES (:content)');
            $stmt->execute(['content' => $content]);
        }
    }
    header('Location: stored-vulnerable.php');
    exit;
}

$comments = $pdo->query('SELECT id, content, created_at FROM xss_comments ORDER BY id DESC')->fetchAll();

vl_header('Stored XSS (Vulnerable)', 'XSS: Stored vulnerable', 'index.php', 'XSS module');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Lab comments</h1>
      <p class="lead">
        Comments are stored using PDO prepared statements, but printed into HTML without output encoding.
      </p>
    </div>
    <span class="badge badge-vuln">Stored vulnerable</span>
  </header>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab active-vuln" href="stored-vulnerable.php">Stored vulnerable</a>
      <a class="tab" href="stored-secure.php">Stored fixed</a>
    </div>
    <form method="post">
      <input type="hidden" name="clear_comments" value="1">
      <button class="button secondary sm" type="submit">Clear comments</button>
    </form>
  </div>

  <section class="panel">
    <form method="post">
      <label for="content">New comment</label>
      <textarea id="content" name="content" rows="3" required placeholder="Write a test comment…"></textarea>
      <button class="button full" type="submit">Save comment</button>
    </form>

    <details class="hint-box">
      <summary>Guided verification samples</summary>
      <div class="payload-list">
        <button type="button" class="payload-chip" onclick="setComment('Hello, normal test comment.')">Plain text</button>
        <button type="button" class="payload-chip" onclick="setComment('<mark>HTML rendered directly</mark>')">&lt;mark&gt; tag</button>
        <button type="button" class="payload-chip" onclick="setComment('<u>Underlined DOM text</u>')">&lt;u&gt; tag</button>
      </div>
    </details>
  </section>

  <section class="explain">
    <div class="panel-head">
      <h2>Stored comments (<span class="measured"><?= count($comments) ?></span>)</h2>
      <span class="badge badge-vuln">Unescaped output</span>
    </div>
    <?php if (!$comments): ?>
      <p class="hint">No comments stored yet.</p>
    <?php endif; ?>
    <?php foreach ($comments as $comment): ?>
      <article class="comment">
        <div class="comment-meta">
          #<?= (int) $comment['id'] ?> / <?= h($comment['created_at']) ?>
        </div>
        <!-- INTENTIONALLY VULNERABLE: output without htmlspecialchars. -->
        <div><?= $comment['content'] ?></div>
      </article>
    <?php endforeach; ?>
  </section>

  <?php
  vl_code_compare(
      "// Vulnerable: browser parses stored content as HTML\n"
      . "echo '<div>' . \$comment['content'] . '</div>';",
      "// Fixed: special characters (<, >, \", ') are encoded\n"
      . "echo '<div>' . htmlspecialchars(\$comment['content'], ENT_QUOTES, 'UTF-8') . '</div>';"
  );
  ?>

  <aside class="notice">
    <strong>Note:</strong> database insertion uses prepared PDO. The vulnerability lives in output rendering, not in SQL. Use Clear comments to reset test entries at any time.
  </aside>

<script>
function setComment(val) {
  document.getElementById('content').value = val;
}
</script>
<?php vl_footer(); ?>
