<?php
declare(strict_types=1);

if (!function_exists('h')) {
    function h(mixed $value): string
    {
        return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
    }
}

/**
 * Renders the shared HTML header and topbar for VulnerableLab (Cobalt theme).
 */
function vl_header(
    string $pageTitle,
    string $moduleSubtitle,
    string $backUrl = '../../index.php',
    string $backLabel = 'Dashboard',
    string $cssPath = '../../assets/css/style.css',
    bool $narrow = true
): void {
    $homeHref = $backUrl !== '' ? $backUrl : 'index.php';
    ?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="VulnerableLab: isolated local PHP and MySQL environment for practicing web security by comparing vulnerable and fixed implementations.">
  <title><?= h($pageTitle) ?> | VulnerableLab</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Familjen+Grotesk:wght@500;600&family=IBM+Plex+Sans:wght@400;500&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
  <link rel="stylesheet" href="<?= h($cssPath) ?>">
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="topbar-left">
      <a class="brand" href="<?= h($homeHref) ?>" aria-label="VulnerableLab home">
        <span class="brand-dots" aria-hidden="true"><span></span><span></span><span></span></span>
        <span class="brand-wordmark">VulnerableLab</span>
      </a>
      <span class="brand-sep" aria-hidden="true"></span>
      <span class="brand-context"><?= h($moduleSubtitle) ?></span>
    </div>
    <div class="topbar-right">
      <?php if ($backUrl !== ''): ?>
        <a class="back" href="<?= h($backUrl) ?>"><?= h($backLabel) ?></a>
      <?php endif; ?>
      <span class="host-tag" role="status">127.0.0.1</span>
    </div>
  </div>
</header>
<main class="container page-main<?= $narrow ? ' narrow' : '' ?>">
<?php
}

/**
 * Renders the shared footer.
 */
function vl_footer(): void
{
    ?>
  <footer class="site-footer">
    <span>VulnerableLab, local training environment</span>
    <span class="measured">PHP + MySQL (localhost)</span>
  </footer>
</main>
</body>
</html>
<?php
}

/**
 * Renders Cobalt's dark graphite code comparison plate (vulnerable vs. fixed).
 */
function vl_code_compare(
    string $vulnCode,
    string $secureCode,
    string $vulnTitle = 'Vulnerable implementation',
    string $secureTitle = 'Fixed implementation'
): void {
    ?>
<section class="diff-panel">
  <div class="diff-header">
    <h2>Code comparison</h2>
    <span class="measured">vulnerable / fixed</span>
  </div>
  <div class="diff-grid">
    <div class="diff-col is-vuln">
      <div class="diff-col-head">
        <span><?= h($vulnTitle) ?></span>
        <span class="badge badge-vuln">Vulnerable</span>
      </div>
      <pre><code><?= h($vulnCode) ?></code></pre>
    </div>
    <div class="diff-col is-secure">
      <div class="diff-col-head">
        <span><?= h($secureTitle) ?></span>
        <span class="badge badge-secure">Fixed</span>
      </div>
      <pre><code><?= h($secureCode) ?></code></pre>
    </div>
  </div>
</section>
<?php
}
