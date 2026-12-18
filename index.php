<?php
declare(strict_types=1);

require_once __DIR__ . '/config/lab.php';
require_once __DIR__ . '/includes/layout.php';

$labs = [
    [
        'num' => '01',
        'title' => 'SQL Injection',
        'desc' => 'Authentication and catalog search with a live SQL query inspector compared against PDO prepared statements.',
        'tags' => ['Login', 'Search', 'PDO'],
        'href' => 'modules/sqli/index.php',
    ],
    [
        'num' => '02',
        'title' => 'Cross-Site Scripting',
        'desc' => 'Hands-on Stored XSS, Reflected XSS, and DOM-based XSS labs with vulnerable and encoded outputs.',
        'tags' => ['Stored', 'Reflected', 'DOM'],
        'href' => 'modules/xss/index.php',
    ],
    [
        'num' => '03',
        'title' => 'IDOR',
        'desc' => 'Identifier tampering on document read and write endpoints using simulated user identities.',
        'tags' => ['Read', 'Write', 'Ownership'],
        'href' => 'modules/idor/index.php',
    ],
    [
        'num' => '04',
        'title' => 'Broken Access Control',
        'desc' => 'Administrative console with role management and audit logs: missing checks compared against server-side RBAC.',
        'tags' => ['RBAC', 'Roles', '403'],
        'href' => 'modules/access-control/index.php',
    ],
    [
        'num' => '05',
        'title' => 'CSRF',
        'desc' => 'Endpoints with and without rotating CSRF tokens paired with a simulated third-party POST page.',
        'tags' => ['Tokens', 'Simulator', 'SameSite'],
        'href' => 'modules/csrf/index.php',
    ],
    [
        'num' => '06',
        'title' => 'Session Security',
        'desc' => 'Session fixation, session_regenerate_id(), and a live JavaScript HttpOnly cookie inspector.',
        'tags' => ['Fixation', 'HttpOnly', 'Cookies'],
        'href' => 'modules/session-security/index.php',
    ],
    [
        'num' => '07',
        'title' => 'Path Traversal',
        'desc' => 'Confined document viewer to test relative path sequences against an allowlist and realpath() check.',
        'tags' => ['Paths', 'Allowlist', 'realpath'],
        'href' => 'modules/path-traversal/index.php',
    ],
    [
        'num' => '08',
        'title' => 'Information Disclosure',
        'desc' => 'Verbose errors, stack traces, debug HTTP headers, HTML comments, and simulated exposed backups.',
        'tags' => ['Errors', 'Headers', 'Backups'],
        'href' => 'modules/info-disclosure/index.php',
    ],
];

vl_header('Lab Dashboard', 'Web application security training', '', '', 'assets/css/style.css', false);
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Web security labs</h1>
      <p class="lead">
        Compare vulnerable and fixed implementations inside an isolated local PHP and MySQL environment.
      </p>
    </div>
    <span class="page-head-meta">08 / 08 active</span>
  </header>

  <section class="lab-ledger" aria-label="Module directory">
    <div class="lab-ledger-head">
      <h2>Learning path</h2>
      <span class="lab-ledger-count">Vulnerable / Fixed</span>
    </div>

    <?php foreach ($labs as $idx => $lab): ?>
      <article class="lab-row">
        <span class="lab-index"><?= h($lab['num']) ?></span>
        <div>
          <h3 class="lab-title"><?= h($lab['title']) ?></h3>
          <div class="lab-tags">
            <?php foreach ($lab['tags'] as $tag): ?>
              <span class="tag"><?= h($tag) ?></span>
            <?php endforeach; ?>
          </div>
        </div>
        <p class="lab-desc"><?= h($lab['desc']) ?></p>
        <div class="lab-action">
          <a class="button <?= $idx === 0 ? '' : 'secondary' ?> sm" href="<?= h($lab['href']) ?>">Open module</a>
        </div>
      </article>
    <?php endforeach; ?>
  </section>

  <aside class="notice">
    <strong>Isolated environment:</strong> run this project only on <code>localhost</code> with fictional data. Never expose it to public networks or use real credentials.
  </aside>
<?php vl_footer(); ?>
