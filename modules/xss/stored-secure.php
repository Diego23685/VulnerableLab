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
    header('Location: stored-secure.php');
    exit;
}

$comments = $pdo->query('SELECT id, content, created_at FROM xss_comments ORDER BY id DESC')->fetchAll();

vl_header('Stored XSS (Fixed)', 'XSS: Stored fixed', 'index.php', 'XSS module');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Protected comments</h1>
      <p class="lead">
        The same records stored in <code>xss_comments</code> are encoded with <code>htmlspecialchars()</code> before printing into HTML.
      </p>
    </div>
    <span class="badge badge-secure">Stored fixed</span>
  </header>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab" href="stored-vulnerable.php">Stored vulnerable</a>
      <a class="tab active-secure" href="stored-secure.php">Stored fixed</a>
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
  </section>

  <section class="explain">
    <div class="panel-head">
      <h2>Stored comments (<span class="measured"><?= count($comments) ?></span>)</h2>
      <span class="badge badge-secure">UTF-8 encoded output</span>
    </div>
    <?php if (!$comments): ?>
      <p class="hint">No comments stored yet.</p>
    <?php endif; ?>
    <?php foreach ($comments as $comment): ?>
      <article class="comment">
        <div class="comment-meta">
          #<?= (int) $comment['id'] ?> / <?= h($comment['created_at']) ?>
        </div>
        <div><?= h($comment['content']) ?></div>
      </article>
    <?php endforeach; ?>
  </section>

  <?php
  vl_code_compare(
      "echo '<div>' . \$comment['content'] . '</div>';",
      "echo '<div>' . htmlspecialchars((string) \$comment['content'], ENT_QUOTES, 'UTF-8') . '</div>';"
  );
  ?>

  <aside class="notice">
    <strong>Mitigation:</strong> <code>htmlspecialchars($text, ENT_QUOTES, 'UTF-8')</code> neutralizes HTML metacharacters. If rich HTML is ever required, apply an allowlist sanitizer and a strict Content Security Policy.
  </aside>
<?php vl_footer(); ?>
