<?php
declare(strict_types=1);

require_once __DIR__ . '/../../config/lab.php';
require_once __DIR__ . '/../../includes/layout.php';

$term = (string) ($_GET['q'] ?? '');

vl_header('Reflected XSS (Fixed)', 'XSS: Reflected fixed', 'index.php', 'XSS module');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Protected search</h1>
      <p class="lead">
        The parameter <code>q</code> is encoded with <code>htmlspecialchars()</code> before being inserted into the HTML document.
      </p>
    </div>
    <span class="badge badge-secure">Reflected fixed</span>
  </header>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab" href="reflected-vulnerable.php<?= $term !== '' ? '?q=' . urlencode($term) : '' ?>">Reflected vulnerable</a>
      <a class="tab active-secure" href="reflected-secure.php<?= $term !== '' ? '?q=' . urlencode($term) : '' ?>">Reflected fixed</a>
    </div>
    <span class="badge badge-secure">Encoded output</span>
  </div>

  <section class="panel">
    <form method="get">
      <label for="q">Search term</label>
      <div class="inline-field">
        <input id="q" name="q" value="<?= h($term) ?>" placeholder="Search in the lab">
        <button class="button" type="submit">Search</button>
      </div>
    </form>

    <?php if ($term !== ''): ?>
      <div class="result success">
        <strong>Safe result for</strong>
        <p><?= h($term) ?></p>
      </div>
    <?php endif; ?>
  </section>

  <?php
  vl_code_compare(
      "echo '<div>' . \$term . '</div>';",
      "echo '<div>' . htmlspecialchars(\$term, ENT_QUOTES, 'UTF-8') . '</div>';"
  );
  ?>

  <aside class="notice">
    <strong>Mitigation:</strong> always encode data according to the output context (HTML body, attribute, URL, or JavaScript).
  </aside>
<?php vl_footer(); ?>
