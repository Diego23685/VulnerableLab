<?php
declare(strict_types=1);

require_once __DIR__ . '/../_demo.php';

$mode = ($_GET['mode'] ?? $_POST['mode'] ?? 'vulnerable') === 'secure' ? 'secure' : 'vulnerable';
$vulnerable = ($mode === 'vulnerable');

$claimedRole = (string) ($_REQUEST['claimed_role'] ?? $currentUser['role']);
$actionFeedback = '';
$actionClass = 'neutral';

if ($vulnerable) {
    $accessGranted = true;
} else {
    $accessGranted = ($currentUser['role'] === 'admin');
    if (!$accessGranted) {
        http_response_code(403);
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['ac_action'])) {
    if ($_POST['ac_action'] === 'reset_roles') {
        $pdo->exec("UPDATE lab_users SET role = 'user' WHERE id IN (1, 2)");
        $pdo->exec("UPDATE lab_users SET role = 'admin' WHERE id = 3");
        $stmtLog = $pdo->prepare('INSERT INTO lab_audit_logs (actor, action, details) VALUES (?, ?, ?)');
        $stmtLog->execute([$currentUser['username'], 'RESET_LAB', 'User roles restored to their default state.']);
        $actionFeedback = 'Roles restored (Alice=user, Bob=user, Admin=admin).';
        $actionClass = 'success';
    } elseif ($_POST['ac_action'] === 'change_role') {
        $targetUserId = (int) ($_POST['target_user_id'] ?? 0);
        $newRole = (string) ($_POST['new_role'] ?? 'user');

        if (!in_array($newRole, ['user', 'admin'], true) || $targetUserId <= 0) {
            $actionFeedback = 'Invalid parameters.';
            $actionClass = 'error';
        } elseif ($vulnerable) {
            $upd = $pdo->prepare('UPDATE lab_users SET role = ? WHERE id = ?');
            $upd->execute([$newRole, $targetUserId]);

            $stmtLog = $pdo->prepare('INSERT INTO lab_audit_logs (actor, action, details) VALUES (?, ?, ?)');
            $stmtLog->execute([
                $currentUser['username'],
                'ROLE_CHANGE_VULNERABLE',
                "Changed user #{$targetUserId} to '{$newRole}' (actual role: {$currentUser['role']}, client param: {$claimedRole}).",
            ]);

            if ($currentUser['role'] !== 'admin') {
                $actionFeedback = "Authorization failure: while signed in as '{$currentUser['username']}' ({$currentUser['role']}), you modified administrative privileges without real authorization.";
                $actionClass = 'exploit';
            } else {
                $actionFeedback = "Updated user #{$targetUserId} role to '{$newRole}'.";
                $actionClass = 'success';
            }
        } else {
            if ($currentUser['role'] !== 'admin') {
                http_response_code(403);
                $actionFeedback = '403 Forbidden: action rejected on the server. Real admin role is required (client claimed_role is ignored).';
                $actionClass = 'error';
            } else {
                $upd = $pdo->prepare('UPDATE lab_users SET role = ? WHERE id = ?');
                $upd->execute([$newRole, $targetUserId]);

                $stmtLog = $pdo->prepare('INSERT INTO lab_audit_logs (actor, action, details) VALUES (?, ?, ?)');
                $stmtLog->execute([
                    $currentUser['username'],
                    'ROLE_CHANGE_FIXED',
                    "Admin updated user #{$targetUserId} role to '{$newRole}'.",
                ]);
                $actionFeedback = "Updated user #{$targetUserId} role to '{$newRole}' after server-side check.";
                $actionClass = 'success';
            }
        }
    }

    $allLabUsers = $pdo->query('SELECT id, username, role FROM lab_users ORDER BY id ASC')->fetchAll();
    $uStmt = $pdo->prepare('SELECT id, username, role FROM lab_users WHERE id = ?');
    $uStmt->execute([$currentUser['id']]);
    $refreshed = $uStmt->fetch(PDO::FETCH_ASSOC);
    if ($refreshed) {
        $currentUser = $refreshed;
    }
    if (!$vulnerable) {
        $accessGranted = ($currentUser['role'] === 'admin');
    }
}

$auditLogs = $pdo->query('SELECT id, actor, action, details, created_at FROM lab_audit_logs ORDER BY id DESC LIMIT 8')->fetchAll();
$unauthorizedAccess = $vulnerable && ($currentUser['role'] !== 'admin');

vl_header('Broken Access Control', 'Module 04: Broken Access Control');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Vertical authorization and server-side RBAC</h1>
      <p class="lead">
        Inspect what happens when an admin console omits server-side role verification or trusts a client-supplied <code>claimed_role=admin</code> parameter.
      </p>
    </div>
    <span class="page-head-meta">04 / 08</span>
  </header>

  <?php vl_identity_bar('?mode=' . $mode); ?>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab <?= $vulnerable ? 'active-vuln' : '' ?>" href="?mode=vulnerable">Vulnerable</a>
      <a class="tab <?= !$vulnerable ? 'active-secure' : '' ?>" href="?mode=secure">Fixed</a>
    </div>
    <form method="post" action="?mode=<?= h($mode) ?>">
      <input type="hidden" name="ac_action" value="reset_roles">
      <button class="button secondary sm" type="submit">Reset roles</button>
    </form>
  </div>

  <section class="panel">
    <div class="panel-head">
      <h2>Administrative console (simulated <code>/admin</code>)</h2>
      <span class="badge <?= $vulnerable ? 'badge-vuln' : 'badge-secure' ?>">
        <?= $vulnerable ? 'No server-side RBAC' : 'Strict server-side RBAC' ?>
      </span>
    </div>

    <?php if ($actionFeedback !== ''): ?>
      <div class="result <?= h($actionClass) ?>">
        <strong><?= h($actionFeedback) ?></strong>
      </div>
    <?php endif; ?>

    <?php if ($unauthorizedAccess): ?>
      <div class="result exploit">
        <strong>Broken Access Control detected</strong>
        <p>
          Active session: <strong><?= h($currentUser['username']) ?></strong> (role <code><?= h($currentUser['role']) ?></code>),
          yet the admin console exposed audit logs and allowed privilege changes.
        </p>
      </div>
    <?php endif; ?>

    <?php if ($accessGranted): ?>
      <div class="panels panels-2">
        <div class="pane">
          <h3>User and role management</h3>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>User</th>
                  <th>Role</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                <?php foreach ($allLabUsers as $u): ?>
                  <tr>
                    <td class="num">#<?= (int) $u['id'] ?></td>
                    <td><strong><?= h($u['username']) ?></strong></td>
                    <td>
                      <span class="badge <?= $u['role'] === 'admin' ? 'badge-amber' : 'badge-info' ?>">
                        <?= h($u['role']) ?>
                      </span>
                    </td>
                    <td>
                      <form method="post" action="?mode=<?= h($mode) ?>">
                        <input type="hidden" name="ac_action" value="change_role">
                        <input type="hidden" name="target_user_id" value="<?= (int) $u['id'] ?>">
                        <input type="hidden" name="claimed_role" value="admin">
                        <input type="hidden" name="new_role" value="<?= $u['role'] === 'admin' ? 'user' : 'admin' ?>">
                        <button class="button secondary sm" type="submit">
                          Set to <?= $u['role'] === 'admin' ? 'user' : 'admin' ?>
                        </button>
                      </form>
                    </td>
                  </tr>
                <?php endforeach; ?>
              </tbody>
            </table>
          </div>
        </div>

        <div class="pane">
          <h3>Internal audit logs</h3>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Actor</th>
                  <th>Event</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                <?php foreach ($auditLogs as $log): ?>
                  <tr>
                    <td><span class="identity-person"><?= h($log['actor']) ?></span></td>
                    <td><code><?= h($log['action']) ?></code></td>
                    <td><?= h($log['details']) ?></td>
                  </tr>
                <?php endforeach; ?>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    <?php else: ?>
      <div class="result error">
        <strong>403 Forbidden: access denied</strong>
        <p>
          The server verified that <strong><?= h($currentUser['username']) ?></strong> has role <code><?= h($currentUser['role']) ?></code>
          and blocked both the admin view and its POST actions.
        </p>
      </div>

      <details class="hint-box">
        <summary>Test a tampered POST request with claimed_role=admin</summary>
        <p class="hint">
          Even if a client submits a hidden field <code>claimed_role=admin</code>, Fixed mode ignores it and enforces only the server-side session role:
        </p>
        <form method="post" action="?mode=secure">
          <input type="hidden" name="ac_action" value="change_role">
          <input type="hidden" name="target_user_id" value="<?= (int) $currentUser['id'] ?>">
          <input type="hidden" name="new_role" value="admin">
          <input type="hidden" name="claimed_role" value="admin">
          <button class="button sm" type="submit">Send tampered POST</button>
        </form>
      </details>
    <?php endif; ?>
  </section>

  <?php
  vl_code_compare(
      "// Vulnerable: trusts a client-supplied role parameter\n"
      . "if (\$_POST['claimed_role'] === 'admin') {\n"
      . "    // Execute privileged action\n"
      . "}",
      "// Fixed: deny by default using server-side session role\n"
      . "if ((\$currentUser['role'] ?? '') !== 'admin') {\n"
      . "    http_response_code(403);\n"
      . "    exit('Access denied');\n"
      . "}\n"
      . "// Execute privileged action only after verifying role"
  );
  ?>

  <section class="explain">
    <h2>Step-by-step guide</h2>
    <ol>
      <li>Select Alice (role <code>user</code>).</li>
      <li>In Vulnerable mode, notice you can open the admin console, view internal audit logs, and promote users to <code>admin</code>.</li>
      <li>Click Reset roles and switch to Fixed mode: both the page and tampered POST requests return <code>403</code>.</li>
      <li>Switch identity to Admin and verify the fixed console grants legitimate access.</li>
    </ol>
  </section>

  <aside class="notice">
    <strong>Core principle:</strong> hiding links in HTML or checking roles in client JavaScript provides zero security. Every endpoint and state-changing handler must enforce authorization on the server.
  </aside>
<?php vl_footer(); ?>
