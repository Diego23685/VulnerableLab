<?php
declare(strict_types=1);

require_once __DIR__ . '/../../config/database.php';
require_once __DIR__ . '/../../includes/layout.php';

$exercise = ($_GET['ex'] ?? $_POST['ex'] ?? 'login') === 'search' ? 'search' : 'login';
$mode = ($_GET['mode'] ?? $_POST['mode'] ?? 'vulnerable') === 'secure' ? 'secure' : 'vulnerable';

$loginResult = null;
$loginError = '';
$executedLoginSql = '';
$email = (string) ($_POST['email'] ?? '');
$password = (string) ($_POST['password'] ?? '');
$bypassDetected = false;

$searchTerm = (string) ($_GET['q'] ?? '');
$searchResults = [];
$searchError = '';
$executedSearchSql = '';

if ($exercise === 'login' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    if ($mode === 'vulnerable') {
        $executedLoginSql = "SELECT id, nombre, correo FROM usuarios_demo\n"
            . "WHERE correo = '{$email}' AND password_plain_demo = '{$password}'\n"
            . "LIMIT 1";
        try {
            $loginResult = $pdo->query($executedLoginSql)->fetch();
            if (is_array($loginResult) && $loginResult) {
                $verifyStmt = $pdo->prepare('SELECT password_plain_demo FROM usuarios_demo WHERE id = ?');
                $verifyStmt->execute([$loginResult['id']]);
                $realPass = (string) $verifyStmt->fetchColumn();
                if ($email !== $loginResult['correo'] || $password !== $realPass) {
                    $bypassDetected = true;
                }
            }
        } catch (PDOException $e) {
            $loginError = $e->getMessage();
        }
    } else {
        $executedLoginSql = "SELECT id, nombre, correo, password_hash\n"
            . "FROM usuarios_demo\n"
            . "WHERE correo = :correo\n"
            . "LIMIT 1\n"
            . "-- Bound parameter: :correo = " . json_encode($email, JSON_UNESCAPED_UNICODE);

        $stmt = $pdo->prepare(
            'SELECT id, nombre, correo, password_hash
             FROM usuarios_demo WHERE correo = :correo LIMIT 1'
        );
        $stmt->execute(['correo' => $email]);
        $candidate = $stmt->fetch();

        if ($candidate && password_verify($password, (string) $candidate['password_hash'])) {
            $loginResult = $candidate;
        }
    }
}

if ($exercise === 'search' && $searchTerm !== '') {
    if ($mode === 'vulnerable') {
        $executedSearchSql = "SELECT id, sku, name, category, price\n"
            . "FROM sqli_products\n"
            . "WHERE name LIKE '%{$searchTerm}%' OR category LIKE '%{$searchTerm}%'";
        try {
            $searchResults = $pdo->query($executedSearchSql)->fetchAll();
        } catch (PDOException $e) {
            $searchError = $e->getMessage();
        }
    } else {
        $like = '%' . $searchTerm . '%';
        $executedSearchSql = "SELECT id, sku, name, category, price\n"
            . "FROM sqli_products\n"
            . "WHERE name LIKE :term1 OR category LIKE :term2\n"
            . "-- Bound parameters treated as literal text: " . json_encode($like, JSON_UNESCAPED_UNICODE);

        $stmt = $pdo->prepare(
            'SELECT id, sku, name, category, price
             FROM sqli_products
             WHERE name LIKE :term1 OR category LIKE :term2'
        );
        $stmt->execute(['term1' => $like, 'term2' => $like]);
        $searchResults = $stmt->fetchAll();
    }
}

vl_header('SQL Injection', 'Module 01: SQL Injection');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>SQL Injection: concatenation vs. prepared statements</h1>
      <p class="lead">
        Inspect how direct string concatenation alters SQL query structure and verify how PDO bound parameters treat every input as literal data.
      </p>
    </div>
    <span class="page-head-meta">01 / 08</span>
  </header>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab <?= $exercise === 'login' ? 'active-info' : '' ?>" href="?ex=login&mode=<?= h($mode) ?>">
        Exercise A: authentication
      </a>
      <a class="tab <?= $exercise === 'search' ? 'active-info' : '' ?>" href="?ex=search&mode=<?= h($mode) ?>">
        Exercise B: catalog search
      </a>
    </div>
    <div class="tabs">
      <a class="tab <?= $mode === 'vulnerable' ? 'active-vuln' : '' ?>" href="?ex=<?= h($exercise) ?>&mode=vulnerable">
        Vulnerable
      </a>
      <a class="tab <?= $mode === 'secure' ? 'active-secure' : '' ?>" href="?ex=<?= h($exercise) ?>&mode=secure">
        Fixed
      </a>
    </div>
  </div>

<?php if ($exercise === 'login'): ?>
  <section class="panel">
    <div class="panel-head">
      <h2>Lab authentication</h2>
      <span class="badge <?= $mode === 'vulnerable' ? 'badge-vuln' : 'badge-secure' ?>">
        <?= $mode === 'vulnerable' ? 'SQL concatenation' : 'Prepared PDO and bcrypt' ?>
      </span>
    </div>

    <form method="post" action="?ex=login&mode=<?= h($mode) ?>">
      <input type="hidden" name="ex" value="login">
      <input type="hidden" name="mode" value="<?= h($mode) ?>">

      <div class="form-grid">
        <div>
          <label for="email">Email address</label>
          <input id="email" name="email" value="<?= h($email) ?>" autocomplete="off" required placeholder="admin@lab.local">
        </div>
        <div>
          <label for="password">Password</label>
          <input id="password" name="password" type="text" value="<?= h($password) ?>" autocomplete="off" required placeholder="Lab123!">
        </div>
      </div>

      <button class="button full" type="submit">Test authentication</button>
    </form>

    <p class="hint">
      Fictional accounts (password <code>Lab123!</code>): <code>admin@lab.local</code>, <code>alice@lab.local</code>, <code>bob@lab.local</code>.
    </p>

    <details class="hint-box">
      <summary>Guided test cases</summary>
      <p class="hint">Select a sample to populate the form and inspect the resulting SQL statement:</p>
      <div class="payload-list">
        <button type="button" class="payload-chip" onclick="fillLogin('admin@lab.local','Lab123!')">Valid login</button>
        <button type="button" class="payload-chip" onclick="fillLogin(&quot;admin@lab.local' -- &quot;,'anything')">SQL comment in email</button>
        <button type="button" class="payload-chip" onclick="fillLogin(&quot;' OR '1'='1' -- &quot;,'x')">Always-true condition</button>
        <button type="button" class="payload-chip" onclick="fillLogin(&quot;admin@lab.local'&quot;,'x')">Unclosed quote</button>
      </div>
    </details>

    <?php if ($executedLoginSql !== ''): ?>
      <div class="result neutral">
        <strong>Executed query inspector</strong>
        <pre><code><?= h($executedLoginSql) ?></code></pre>
      </div>
    <?php endif; ?>

    <?php if ($loginError !== ''): ?>
      <div class="result error">
        <strong>SQL engine error exposed</strong>
        <pre><?= h($loginError) ?></pre>
      </div>
    <?php endif; ?>

    <?php if (is_array($loginResult) && $loginResult): ?>
      <div class="result <?= $bypassDetected ? 'exploit' : 'success' ?>">
        <strong><?= $bypassDetected ? 'Anomaly detected: authentication bypassed via SQL injection' : 'Authentication accepted' ?></strong>
        <p>Authenticated user: <strong><?= h($loginResult['nombre']) ?></strong> (<code><?= h($loginResult['correo']) ?></code>).</p>
        <?php if ($bypassDetected): ?>
          <p>The query returned a record without verifying the actual password because the input altered the <code>WHERE</code> clause. Switch to Fixed mode and repeat the same test.</p>
        <?php endif; ?>
      </div>
    <?php elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && $loginError === ''): ?>
      <div class="result neutral">
        <strong>Authentication rejected</strong>
        <p>No valid match was found for the submitted credentials.</p>
      </div>
    <?php endif; ?>
  </section>

  <?php
  vl_code_compare(
      "\$sql = \"SELECT id, nombre, correo FROM usuarios_demo\n"
      . "        WHERE correo = '{\$email}'\n"
      . "          AND password_plain_demo = '{\$password}'\n"
      . "        LIMIT 1\";\n"
      . "\$result = \$pdo->query(\$sql)->fetch();",
      "\$stmt = \$pdo->prepare(\n"
      . "    'SELECT id, nombre, correo, password_hash\n"
      . "     FROM usuarios_demo WHERE correo = :correo LIMIT 1'\n"
      . ");\n"
      . "\$stmt->execute(['correo' => \$email]);\n"
      . "\$user = \$stmt->fetch();\n"
      . "if (\$user && password_verify(\$password, \$user['password_hash'])) {\n"
      . "    // Valid access\n"
      . "}"
  );
  ?>

<?php else: ?>
  <section class="panel">
    <div class="panel-head">
      <h2>Fictional catalog search</h2>
      <span class="badge <?= $mode === 'vulnerable' ? 'badge-vuln' : 'badge-secure' ?>">
        <?= $mode === 'vulnerable' ? 'Concatenated LIKE' : 'Bound LIKE parameters' ?>
      </span>
    </div>

    <form method="get">
      <input type="hidden" name="ex" value="search">
      <input type="hidden" name="mode" value="<?= h($mode) ?>">
      <label for="q">Search product or category</label>
      <div class="inline-field">
        <input id="q" name="q" value="<?= h($searchTerm) ?>" placeholder="Firewall, Networking, Books…">
        <button class="button" type="submit">Search</button>
      </div>
    </form>

    <details class="hint-box">
      <summary>Guided test cases</summary>
      <div class="payload-list">
        <a class="payload-chip" href="?ex=search&mode=<?= h($mode) ?>&q=Firewall">Firewall (normal)</a>
        <a class="payload-chip" href="?ex=search&mode=<?= h($mode) ?>&q=<?= urlencode("' OR '1'='1") ?>">List all rows with OR</a>
        <a class="payload-chip" href="?ex=search&mode=<?= h($mode) ?>&q=<?= urlencode("none%' UNION SELECT id, correo, nombre, 'usuarios_demo', 0 FROM usuarios_demo -- ") ?>">UNION with usuarios_demo</a>
      </div>
    </details>

    <?php if ($executedSearchSql !== ''): ?>
      <div class="result neutral">
        <strong>Executed query inspector</strong>
        <pre><code><?= h($executedSearchSql) ?></code></pre>
      </div>
    <?php endif; ?>

    <?php if ($searchError !== ''): ?>
      <div class="result error">
        <strong>SQL error returned</strong>
        <pre><?= h($searchError) ?></pre>
      </div>
    <?php endif; ?>

    <?php if ($searchTerm !== '' && $searchError === ''): ?>
      <div class="result <?= count($searchResults) > 0 ? 'success' : 'neutral' ?>">
        <strong>Results found: <span class="measured"><?= count($searchResults) ?></span></strong>
        <?php if ($searchResults): ?>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>SKU</th>
                  <th>Name</th>
                  <th>Category</th>
                  <th>Price</th>
                </tr>
              </thead>
              <tbody>
                <?php foreach ($searchResults as $row): ?>
                  <tr>
                    <td class="num"><?= h($row['id'] ?? '') ?></td>
                    <td><code><?= h($row['sku'] ?? '') ?></code></td>
                    <td><?= h($row['name'] ?? '') ?></td>
                    <td><?= h($row['category'] ?? '') ?></td>
                    <td class="num">$<?= h($row['price'] ?? '') ?></td>
                  </tr>
                <?php endforeach; ?>
              </tbody>
            </table>
          </div>
        <?php else: ?>
          <p>No products matched <code><?= h($searchTerm) ?></code>.</p>
        <?php endif; ?>
      </div>
    <?php endif; ?>
  </section>

  <?php
  vl_code_compare(
      "\$sql = \"SELECT id, sku, name, category, price\n"
      . "        FROM sqli_products\n"
      . "        WHERE name LIKE '%{\$q}%'\n"
      . "           OR category LIKE '%{\$q}%'\";\n"
      . "\$rows = \$pdo->query(\$sql)->fetchAll();",
      "\$like = '%' . \$q . '%';\n"
      . "\$stmt = \$pdo->prepare(\n"
      . "    'SELECT id, sku, name, category, price\n"
      . "     FROM sqli_products\n"
      . "     WHERE name LIKE :t1 OR category LIKE :t2'\n"
      . ");\n"
      . "\$stmt->execute(['t1' => \$like, 't2' => \$like]);\n"
      . "\$rows = \$stmt->fetchAll();"
  );
  ?>
<?php endif; ?>

  <section class="explain">
    <h2>What to observe</h2>
    <ol>
      <li>Verify normal authentication first using a valid demo account.</li>
      <li>In Vulnerable mode, inspect how quotes and SQL operators become part of the executed statement.</li>
      <li>Switch to Fixed mode and repeat the exact same input: the SQL engine separates query syntax from bound data.</li>
      <li>Fixed mode also verifies passwords with <code>password_verify()</code> against bcrypt hashes instead of comparing plaintext in SQL.</li>
    </ol>
  </section>

  <aside class="notice">
    <strong>Educational scope:</strong> this module operates exclusively on fictional local tables inside <code>vulnerablelab</code>.
  </aside>

<script>
function fillLogin(email, pass) {
  document.getElementById('email').value = email;
  document.getElementById('password').value = pass;
}
</script>
<?php vl_footer(); ?>
