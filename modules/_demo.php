<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/lab.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/layout.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['demo_user'])) {
    $_SESSION['demo_user_id'] = (int) $_POST['demo_user'];
}

if (!isset($_SESSION['demo_user_id'])) {
    $_SESSION['demo_user_id'] = 1;
}

$allLabUsers = $pdo->query('SELECT id, username, role FROM lab_users ORDER BY id ASC')->fetchAll();

$stmt = $pdo->prepare('SELECT id, username, role FROM lab_users WHERE id = ?');
$stmt->execute([$_SESSION['demo_user_id']]);
$currentUser = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$currentUser) {
    $_SESSION['demo_user_id'] = 1;
    $stmt->execute([1]);
    $currentUser = $stmt->fetch(PDO::FETCH_ASSOC);
}

/**
 * Renders the simulated identity bar used by IDOR, Access Control, and CSRF labs.
 */
function vl_identity_bar(?string $redirectAction = null): void
{
    global $currentUser, $allLabUsers;
    $isAdmin = ($currentUser['role'] === 'admin');
    $actionAttr = $redirectAction !== null ? ' action="' . h($redirectAction) . '"' : '';
    ?>
<section class="identity-bar" aria-label="Simulated lab identity">
  <div class="identity-info">
    <span class="identity-meta">Simulated session</span>
    <span class="identity-person"><?= h($currentUser['username']) ?></span>
    <span class="badge <?= $isAdmin ? 'badge-amber' : 'badge-info' ?>"><?= h($currentUser['role']) ?></span>
    <span class="measured">id #<?= (int) $currentUser['id'] ?></span>
  </div>
  <form method="POST"<?= $actionAttr ?> class="identity-form">
    <label for="demo_user">Switch identity</label>
    <select id="demo_user" name="demo_user">
      <?php foreach ($allLabUsers as $u): ?>
        <option value="<?= (int) $u['id'] ?>" <?= ((int) $currentUser['id'] === (int) $u['id']) ? 'selected' : '' ?>>
          <?= h($u['username']) ?> (<?= h($u['role']) ?>)
        </option>
      <?php endforeach; ?>
    </select>
    <button class="button secondary sm" type="submit">Apply</button>
  </form>
</section>
<?php
}

function demoHeader(string $title, string $subtitle = 'Hands-on lab', string $backUrl = '../../index.php', string $backLabel = 'Dashboard'): void
{
    vl_header($title, $subtitle, $backUrl, $backLabel);
    vl_identity_bar();
}

function demoFooter(): void
{
    vl_footer();
}
