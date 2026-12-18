<?php
declare(strict_types=1);

require_once __DIR__ . '/../../config/lab.php';
require_once __DIR__ . '/../../includes/layout.php';

$term = (string) ($_GET['q'] ?? '');

vl_header('Reflected XSS (Vulnerable)', 'XSS: Reflected vulnerable', 'index.php', 'XSS module');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Demo search</h1>
      <p class="lead">
        The query parameter <code>q</code> is inserted directly into the result block without HTML output encoding.
      </p>
    </div>
    <span class="badge badge-vuln">Reflected vulnerable</span>
  </header>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab active-vuln" href="reflected-vulnerable.php<?= $term !== '' ? '?q=' . urlencode($term) : '' ?>">Reflected vulnerable</a>
      <a class="tab" href="reflected-secure.php<?= $term !== '' ? '?q=' . urlencode($term) : '' ?>">Reflected fixed</a>
    </div>
    <span class="badge badge-vuln">Raw HTML reflection</span>
  </div>

  <section class="panel">
    <form method="get">
      <label for="q">Search term</label>
      <div class="inline-field">
        <input id="q" name="q" value="<?= h($term) ?>" placeholder="Search in the lab">
        <button class="button" type="submit">Search</button>
      </div>
    </form>

    <details class="hint-box">
      <summary>Guided verification samples</summary>
      <div class="payload-list">
        <a class="payload-chip" href="?q=OWASP">OWASP (normal)</a>
        <a class="payload-chip" href="?q=<?= urlencode('<mark>Reflected as HTML</mark>') ?>">&lt;mark&gt; reflected</a>
        <a class="payload-chip" href="?q=<?= urlencode('<u>Underlined</u> and <em>emphasized</em>') ?>">Formatting tags</a>
      </div>
    </details>

    <?php if ($term !== ''): ?>
      <div class="result error">
        <strong>Result for</strong>
        <p>
          <!-- INTENTIONALLY VULNERABLE: reflection without output encoding. -->
          <?= $term ?>
        </p>
      </div>
    <?php endif; ?>
  </section>

  <?php
  vl_code_compare(
      "\$term = (string) (\$_GET['q'] ?? '');\n"
      . "echo '<div>' . \$term . '</div>';",
      "\$term = (string) (\$_GET['q'] ?? '');\n"
      . "echo '<div>' . htmlspecialchars(\$term, ENT_QUOTES, 'UTF-8') . '</div>';"
  );
  ?>

  <aside class="notice">
    <strong>Technical note:</strong> the input <code>value</code> attribute is encoded to keep the form intact; the vulnerable sink is inside the result block. Switch to Reflected fixed keeping the same <code>q</code> parameter.
  </aside>
<?php vl_footer(); ?>
