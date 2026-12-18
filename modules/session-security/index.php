<?php
declare(strict_types=1);

require_once __DIR__ . '/../../config/database.php';
require_once __DIR__ . '/../../includes/layout.php';

$mode = ($_GET['mode'] ?? $_POST['mode'] ?? 'vulnerable') === 'secure' ? 'secure' : 'vulnerable';
$vulnerable = ($mode === 'vulnerable');

if (empty($_SESSION['ss_token'])) {
    $_SESSION['ss_token'] = 'LAB-' . bin2hex(random_bytes(8));
}
if (!isset($_SESSION['ss_fixed_from_url'])) {
    $_SESSION['ss_fixed_from_url'] = false;
}

$feedback = '';
$feedbackType = 'neutral';
$beforeLoginToken = (string) $_SESSION['ss_token'];
$afterLoginToken = '';

if (isset($_GET['sid']) && trim((string) $_GET['sid']) !== '') {
    $incomingSid = preg_replace('/[^A-Za-z0-9_-]/', '', (string) $_GET['sid']);
    if ($incomingSid !== '') {
        if ($vulnerable) {
            $_SESSION['ss_token'] = $incomingSid;
            $_SESSION['ss_fixed_from_url'] = true;
            $beforeLoginToken = $incomingSid;
            $feedback = "Vulnerable mode accepted ?sid={$incomingSid} and set it as the active session token before login.";
            $feedbackType = 'warning';
        } else {
            $feedback = "Fixed mode ignored ?sid={$incomingSid} from the URL. External session IDs are never accepted.";
            $feedbackType = 'success';
        }
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['ss_action'] ?? '');

    if ($action === 'login') {
        $email = trim((string) ($_POST['email'] ?? ''));
        $password = (string) ($_POST['password'] ?? '');

        $stmt = $pdo->prepare('SELECT id, nombre, correo, password_hash FROM usuarios_demo WHERE correo = ? LIMIT 1');
        $stmt->execute([$email]);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);

        if ($user && password_verify($password, (string) $user['password_hash'])) {
            $beforeLoginToken = (string) $_SESSION['ss_token'];

            if ($vulnerable) {
                $_SESSION['ss_user'] = [
                    'id' => (int) $user['id'],
                    'nombre' => (string) $user['nombre'],
                    'correo' => (string) $user['correo'],
                ];
                $afterLoginToken = (string) $_SESSION['ss_token'];

                setcookie('vl_demo_session', $afterLoginToken, [
                    'expires' => time() + 1800,
                    'path' => '/',
                    'secure' => false,
                    'httponly' => false,
                    'samesite' => 'Lax',
                ]);

                if ($_SESSION['ss_fixed_from_url']) {
                    $feedback = "Session Fixation confirmed: the user authenticated while keeping the pre-set session token ({$afterLoginToken}).";
                    $feedbackType = 'exploit';
                } else {
                    $feedback = "Signed in without regenerating the session ID. The previous identifier ({$beforeLoginToken}) remains valid after login.";
                    $feedbackType = 'warning';
                }
            } else {
                session_regenerate_id(true);
                $newToken = 'SEC-' . bin2hex(random_bytes(16));
                $_SESSION['ss_token'] = $newToken;
                $_SESSION['ss_fixed_from_url'] = false;
                $_SESSION['ss_user'] = [
                    'id' => (int) $user['id'],
                    'nombre' => (string) $user['nombre'],
                    'correo' => (string) $user['correo'],
                ];
                $afterLoginToken = $newToken;

                setcookie('vl_demo_session', $newToken, [
                    'expires' => time() + 1800,
                    'path' => '/',
                    'secure' => (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'),
                    'httponly' => true,
                    'samesite' => 'Strict',
                ]);

                $feedback = 'Secure login completed: session_regenerate_id(true) issued a new session and invalidated the previous identifier.';
                $feedbackType = 'success';
            }
        } else {
            $feedback = 'Invalid credentials. Use admin@lab.local or alice@lab.local with password Lab123!.';
            $feedbackType = 'error';
        }
    } elseif ($action === 'logout') {
        if ($vulnerable) {
            unset($_SESSION['ss_user']);
            $feedback = 'Incomplete logout (vulnerable): the user variable was cleared, but the session ID and cookie were neither invalidated nor regenerated.';
            $feedbackType = 'warning';
        } else {
            unset($_SESSION['ss_user']);
            $_SESSION['ss_fixed_from_url'] = false;
            session_regenerate_id(true);
            $_SESSION['ss_token'] = 'SEC-' . bin2hex(random_bytes(16));

            setcookie('vl_demo_session', '', [
                'expires' => time() - 3600,
                'path' => '/',
                'httponly' => true,
                'samesite' => 'Strict',
            ]);
            $feedback = 'Secure logout completed: session state cleared, ID regenerated, and cookie expired.';
            $feedbackType = 'success';
        }
    } elseif ($action === 'set_cookie_only') {
        $token = (string) $_SESSION['ss_token'];
        if ($vulnerable) {
            setcookie('vl_demo_session', $token, [
                'expires' => time() + 1800,
                'path' => '/',
                'secure' => false,
                'httponly' => false,
                'samesite' => 'Lax',
            ]);
            $feedback = 'Demo cookie issued without the HttpOnly flag. Check the document.cookie inspector.';
            $feedbackType = 'warning';
        } else {
            setcookie('vl_demo_session', $token, [
                'expires' => time() + 1800,
                'path' => '/',
                'secure' => (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'),
                'httponly' => true,
                'samesite' => 'Strict',
            ]);
            $feedback = 'Demo cookie issued with HttpOnly=true and SameSite=Strict. JavaScript cannot read it.';
            $feedbackType = 'success';
        }
    }
}

$loggedUser = $_SESSION['ss_user'] ?? null;
$currentToken = (string) $_SESSION['ss_token'];
$phpSidPreview = substr(session_id(), 0, 12) . '…';

vl_header('Session Security', 'Module 06: Session Security');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Session Fixation and cookie hardening</h1>
      <p class="lead">
        Verify why regenerating session IDs upon login (<code>session_regenerate_id(true)</code>) and setting <code>HttpOnly</code> and <code>SameSite</code> cookie flags are essential.
      </p>
    </div>
    <span class="page-head-meta">06 / 08</span>
  </header>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab <?= $vulnerable ? 'active-vuln' : '' ?>" href="?mode=vulnerable">Vulnerable</a>
      <a class="tab <?= !$vulnerable ? 'active-secure' : '' ?>" href="?mode=secure">Fixed</a>
    </div>
    <span class="badge <?= $vulnerable ? 'badge-vuln' : 'badge-secure' ?>">
      <?= $vulnerable ? 'No regeneration, HttpOnly off' : 'Regeneration, HttpOnly and SameSite=Strict' ?>
    </span>
  </div>

  <?php if ($feedback !== ''): ?>
    <div class="result <?= h($feedbackType) ?>">
      <strong><?= h($feedback) ?></strong>
    </div>
  <?php endif; ?>

  <div class="panels panels-2">
    <section class="panel">
      <h2>1. Session lifecycle and fixation</h2>

      <div class="result neutral">
        <p><strong>Status:</strong>
          <?php if ($loggedUser): ?>
            <span class="badge badge-secure">Signed in: <?= h($loggedUser['nombre']) ?></span>
          <?php else: ?>
            <span class="badge badge-info">Anonymous</span>
          <?php endif; ?>
        </p>
        <p><strong>Lab session token:</strong> <code><?= h($currentToken) ?></code></p>
        <p><strong>PHPSESSID (prefix):</strong> <code><?= h($phpSidPreview) ?></code></p>
        <?php if ($afterLoginToken !== ''): ?>
          <p>
            <strong>Login comparison:</strong>
            before <code><?= h($beforeLoginToken) ?></code>, after <code><?= h($afterLoginToken) ?></code>
            <?php if ($beforeLoginToken === $afterLoginToken): ?>
              <span class="badge badge-vuln">ID unchanged</span>
            <?php else: ?>
              <span class="badge badge-secure">ID regenerated</span>
            <?php endif; ?>
          </p>
        <?php endif; ?>
      </div>

      <p class="hint">Step A: simulate opening a link that attempts to fix a session ID via URL:</p>
      <div class="payload-list">
        <a class="payload-chip" href="?mode=<?= h($mode) ?>&sid=FIXED-SID-2026">
          ?mode=<?= h($mode) ?>&amp;sid=FIXED-SID-2026
        </a>
      </div>

      <form method="post" action="?mode=<?= h($mode) ?>">
        <input type="hidden" name="ss_action" value="login">
        <label for="ss-email">Step B: sign in (fictional account)</label>
        <input id="ss-email" name="email" value="admin@lab.local" required>
        <label for="ss-pass">Password</label>
        <input id="ss-pass" name="password" type="password" value="Lab123!" required>
        <button class="button full" type="submit">
          Sign in (<?= $vulnerable ? 'vulnerable' : 'fixed' ?> mode)
        </button>
      </form>

      <?php if ($loggedUser): ?>
        <form method="post" action="?mode=<?= h($mode) ?>">
          <input type="hidden" name="ss_action" value="logout">
          <button class="button secondary full" type="submit">Sign out</button>
        </form>
      <?php endif; ?>
    </section>

    <section class="panel">
      <h2>2. Cookie security attributes</h2>
      <p class="hint">
        Issue the <code>vl_demo_session</code> cookie in the current mode and verify whether browser JavaScript can read it via <code>document.cookie</code>.
      </p>

      <form method="post" action="?mode=<?= h($mode) ?>">
        <input type="hidden" name="ss_action" value="set_cookie_only">
        <button class="button secondary full" type="submit">
          Issue cookie (<?= $vulnerable ? 'without HttpOnly' : 'with HttpOnly and SameSite=Strict' ?>)
        </button>
      </form>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Attribute</th>
              <th>Vulnerable</th>
              <th>Fixed</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td><code>HttpOnly</code></td>
              <td><span class="badge badge-vuln">false</span></td>
              <td><span class="badge badge-secure">true</span></td>
            </tr>
            <tr>
              <td><code>SameSite</code></td>
              <td><span class="badge badge-amber">Lax / omitted</span></td>
              <td><span class="badge badge-secure">Strict</span></td>
            </tr>
            <tr>
              <td><code>Secure</code></td>
              <td><span class="badge badge-vuln">false</span></td>
              <td><span class="badge badge-info">true over HTTPS</span></td>
            </tr>
            <tr>
              <td><code>use_strict_mode</code></td>
              <td><span class="badge badge-vuln">Disabled</span></td>
              <td><span class="badge badge-secure">1 (enabled)</span></td>
            </tr>
          </tbody>
        </table>
      </div>

      <div id="cookie-box" class="result neutral">
        <strong>JavaScript inspector (<code>document.cookie</code>)</strong>
        <pre id="cookie-readout">Evaluating…</pre>
        <p id="cookie-verdict" class="hint"></p>
      </div>
    </section>
  </div>

  <?php
  vl_code_compare(
      "// Vulnerable: accepts ID from URL and issues JS-readable cookie\n"
      . "if (isset(\$_GET['sid'])) {\n"
      . "    \$_SESSION['token'] = \$_GET['sid'];\n"
      . "}\n"
      . "setcookie('vl_demo_session', \$token, ['httponly' => false]);",
      "// Fixed: strict mode, ID regeneration on login, hardened cookie flags\n"
      . "ini_set('session.use_strict_mode', '1');\n"
      . "session_regenerate_id(true);\n"
      . "setcookie('vl_demo_session', \$newToken, [\n"
      . "    'path'     => '/',\n"
      . "    'secure'   => true,\n"
      . "    'httponly' => true,\n"
      . "    'samesite' => 'Strict',\n"
      . "]);"
  );
  ?>

  <section class="explain">
    <h2>What to observe</h2>
    <ol>
      <li>In Vulnerable mode, open <code>?sid=FIXED-SID-2026</code> and sign in: the session token stays identical after authentication.</li>
      <li>Check the JavaScript inspector to confirm <code>vl_demo_session</code> is exposed in <code>document.cookie</code>.</li>
      <li>Switch to Fixed mode and repeat: the URL parameter is ignored, the session ID is regenerated, and <code>vl_demo_session</code> is hidden from JavaScript.</li>
    </ol>
  </section>

  <aside class="notice">
    <strong>HTTPS note:</strong> in production over TLS/HTTPS, always set <code>Secure</code> to <code>true</code> so session cookies are never transmitted over plaintext HTTP.
  </aside>

<script>
(function inspectCookies() {
  const raw = document.cookie || '(no cookies readable from JavaScript)';
  const readout = document.getElementById('cookie-readout');
  const verdict = document.getElementById('cookie-verdict');
  const box = document.getElementById('cookie-box');

  readout.textContent = raw;
  if (raw.includes('vl_demo_session=')) {
    box.className = 'result exploit';
    verdict.textContent = 'The vl_demo_session cookie is readable from JavaScript (missing HttpOnly).';
  } else {
    box.className = 'result success';
    verdict.textContent = 'The vl_demo_session cookie is not accessible from JavaScript (protected by HttpOnly or not yet issued).';
  }
})();
</script>
<?php vl_footer(); ?>
