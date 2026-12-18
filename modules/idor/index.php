<?php
declare(strict_types=1);

require_once __DIR__ . '/../_demo.php';

$mode = ($_GET['mode'] ?? $_POST['mode'] ?? 'vulnerable') === 'secure' ? 'secure' : 'vulnerable';
$vulnerable = ($mode === 'vulnerable');
$documentId = isset($_REQUEST['id']) ? max(1, (int) $_REQUEST['id']) : 1;

$actionMessage = '';
$actionType = 'neutral';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['idor_action'])) {
    if ($_POST['idor_action'] === 'reset_docs') {
        $defaults = [
            1 => 'Consulting services summary for Alice. Fictional amount: $420.00. Status: Paid.',
            2 => 'Private document owned by Bob. Fictional general checkup result: cleared. Internal code: LAB-BOB-882.',
            3 => 'Internal draft by Alice covering quarterly OWASP control review items.',
            4 => 'Fictional confidential agreement managed by Bob. Auto-renewal clause: 12 months.',
            5 => 'Admin-only report. Fictional finding: backup token rotated on 03/01. Internal use only.',
        ];
        $upd = $pdo->prepare('UPDATE lab_documents SET content = ? WHERE id = ?');
        foreach ($defaults as $id => $text) {
            $upd->execute([$text, $id]);
        }
        $actionMessage = 'Sample documents restored to their default content.';
        $actionType = 'success';
    } elseif ($_POST['idor_action'] === 'update_doc') {
        $newContent = trim((string) ($_POST['content'] ?? ''));
        if ($newContent !== '') {
            if ($vulnerable) {
                $check = $pdo->prepare('SELECT owner_id FROM lab_documents WHERE id = ?');
                $check->execute([$documentId]);
                $ownerId = $check->fetchColumn();

                $upd = $pdo->prepare('UPDATE lab_documents SET content = ? WHERE id = ?');
                $upd->execute([$newContent, $documentId]);

                if ($ownerId !== false && (int) $ownerId !== (int) $currentUser['id']) {
                    $actionMessage = 'Write IDOR detected: you modified document #' . $documentId . ' without owning it.';
                    $actionType = 'exploit';
                } else {
                    $actionMessage = 'Document #' . $documentId . ' updated successfully.';
                    $actionType = 'success';
                }
            } else {
                if ($currentUser['role'] === 'admin') {
                    $upd = $pdo->prepare('UPDATE lab_documents SET content = ? WHERE id = ?');
                    $upd->execute([$newContent, $documentId]);
                    $updated = $upd->rowCount() > 0;
                } else {
                    $upd = $pdo->prepare('UPDATE lab_documents SET content = ? WHERE id = ? AND owner_id = ?');
                    $upd->execute([$newContent, $documentId, $currentUser['id']]);
                    $updated = $upd->rowCount() > 0;
                }

                if ($updated) {
                    $actionMessage = 'Document #' . $documentId . ' updated after ownership verification.';
                    $actionType = 'success';
                } else {
                    http_response_code(403);
                    $actionMessage = '403 Forbidden: you do not have permission to edit document #' . $documentId . '.';
                    $actionType = 'error';
                }
            }
        }
    }
}

if ($vulnerable) {
    $stmt = $pdo->prepare(
        'SELECT d.id, d.title, d.content, d.owner_id, u.username AS owner_name
         FROM lab_documents d
         LEFT JOIN lab_users u ON u.id = d.owner_id
         WHERE d.id = ?'
    );
    $stmt->execute([$documentId]);
    $document = $stmt->fetch(PDO::FETCH_ASSOC);
} else {
    if ($currentUser['role'] === 'admin') {
        $stmt = $pdo->prepare(
            'SELECT d.id, d.title, d.content, d.owner_id, u.username AS owner_name
             FROM lab_documents d
             LEFT JOIN lab_users u ON u.id = d.owner_id
             WHERE d.id = ?'
        );
        $stmt->execute([$documentId]);
    } else {
        $stmt = $pdo->prepare(
            'SELECT d.id, d.title, d.content, d.owner_id, u.username AS owner_name
             FROM lab_documents d
             LEFT JOIN lab_users u ON u.id = d.owner_id
             WHERE d.id = ? AND d.owner_id = ?'
        );
        $stmt->execute([$documentId, $currentUser['id']]);
    }
    $document = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$document) {
        http_response_code(403);
    }
}

$unauthorizedRead = $vulnerable && $document && ((int) $document['owner_id'] !== (int) $currentUser['id']) && ($currentUser['role'] !== 'admin');

$ownStmt = $pdo->prepare('SELECT id, title FROM lab_documents WHERE owner_id = ? ORDER BY id ASC');
$ownStmt->execute([$currentUser['id']]);
$myDocs = $ownStmt->fetchAll(PDO::FETCH_ASSOC);

$allDocIds = $pdo->query('SELECT id FROM lab_documents ORDER BY id ASC')->fetchAll(PDO::FETCH_COLUMN);

vl_header('IDOR Lab', 'Module 03: IDOR');
?>
  <header class="page-head">
    <div class="page-head-copy">
      <h1>Ownership enforcement on object IDs (IDOR)</h1>
      <p class="lead">
        Observe how changing a numeric <code>id</code> parameter lets a user read or edit another user's documents when the server skips ownership checks.
      </p>
    </div>
    <span class="page-head-meta">03 / 08</span>
  </header>

  <?php vl_identity_bar('?id=' . (int) $documentId . '&mode=' . $mode); ?>

  <div class="mode-bar">
    <div class="tabs">
      <a class="tab <?= $vulnerable ? 'active-vuln' : '' ?>" href="?id=<?= (int) $documentId ?>&mode=vulnerable">
        Vulnerable
      </a>
      <a class="tab <?= !$vulnerable ? 'active-secure' : '' ?>" href="?id=<?= (int) $documentId ?>&mode=secure">
        Fixed
      </a>
    </div>
    <form method="post" action="?id=<?= (int) $documentId ?>&mode=<?= h($mode) ?>">
      <input type="hidden" name="idor_action" value="reset_docs">
      <button class="button secondary sm" type="submit">Reset documents</button>
    </form>
  </div>

  <div class="panels panels-2">
    <section class="panel">
      <h2>Your assigned documents</h2>
      <p class="hint">
        Documents owned by <strong><?= h($currentUser['username']) ?></strong>:
      </p>
      <?php if ($myDocs): ?>
        <div class="payload-list">
          <?php foreach ($myDocs as $md): ?>
            <a class="payload-chip" href="?id=<?= (int) $md['id'] ?>&mode=<?= h($mode) ?>">
              #<?= (int) $md['id'] ?> <?= h($md['title']) ?>
            </a>
          <?php endforeach; ?>
        </div>
      <?php else: ?>
        <p class="hint">This user owns no documents.</p>
      <?php endif; ?>

      <p class="hint">Test any document ID in the URL:</p>
      <div class="payload-list">
        <?php foreach ($allDocIds as $did): ?>
          <a class="payload-chip" href="?id=<?= (int) $did ?>&mode=<?= h($mode) ?>">
            ?id=<?= (int) $did ?>
          </a>
        <?php endforeach; ?>
      </div>

      <form method="get">
        <label for="doc-id">Lookup by manual ID</label>
        <div class="inline-field">
          <input id="doc-id" type="number" name="id" value="<?= (int) $documentId ?>" min="1" required>
          <input type="hidden" name="mode" value="<?= h($mode) ?>">
          <button class="button secondary" type="submit">Inspect</button>
        </div>
      </form>
    </section>

    <section class="panel">
      <div class="panel-head">
        <h2>Document <span class="measured">#<?= (int) $documentId ?></span></h2>
        <span class="badge <?= $vulnerable ? 'badge-vuln' : 'badge-secure' ?>">
          <?= $vulnerable ? 'No owner_id check' : 'Enforcing owner_id' ?>
        </span>
      </div>

      <?php if ($actionMessage !== ''): ?>
        <div class="result <?= h($actionType) ?>">
          <strong><?= h($actionMessage) ?></strong>
        </div>
      <?php endif; ?>

      <?php if ($unauthorizedRead): ?>
        <div class="result exploit">
          <strong>Read IDOR detected</strong>
          <p>
            Active session: <strong><?= h($currentUser['username']) ?></strong> (<code>#<?= (int) $currentUser['id'] ?></code>).
            The server returned a document owned by <strong><?= h($document['owner_name'] ?? ('ID ' . $document['owner_id'])) ?></strong>.
          </p>
        </div>
      <?php endif; ?>

      <?php if ($document): ?>
        <div class="result neutral">
          <h3><?= h($document['title']) ?></h3>
          <p><?= h($document['content']) ?></p>
          <p class="hint">
            Actual owner: <strong><?= h($document['owner_name'] ?? 'Unknown') ?></strong>
            (<code>owner_id = <?= (int) $document['owner_id'] ?></code>)
          </p>
        </div>

        <form method="post" action="?id=<?= (int) $documentId ?>&mode=<?= h($mode) ?>">
          <input type="hidden" name="idor_action" value="update_doc">
          <input type="hidden" name="id" value="<?= (int) $documentId ?>">
          <input type="hidden" name="mode" value="<?= h($mode) ?>">
          <label for="doc-content">Edit content (write IDOR test)</label>
          <textarea id="doc-content" name="content" rows="3" required><?= h($document['content']) ?></textarea>
          <button class="button full" type="submit">Save changes</button>
        </form>
      <?php else: ?>
        <div class="result error">
          <strong>Access denied (403 Forbidden) or missing resource</strong>
          <p>The server verified that document <code>#<?= (int) $documentId ?></code> does not belong to <strong><?= h($currentUser['username']) ?></strong>.</p>
        </div>
      <?php endif; ?>
    </section>
  </div>

  <?php
  vl_code_compare(
      "// Vulnerable: trusts the requested ID without checking ownership\n"
      . "\$stmt = \$pdo->prepare('SELECT * FROM lab_documents WHERE id = ?');\n"
      . "\$stmt->execute([\$documentId]);",
      "// Fixed: requires owner_id to match the authenticated session\n"
      . "\$stmt = \$pdo->prepare(\n"
      . "    'SELECT * FROM lab_documents WHERE id = ? AND owner_id = ?'\n"
      . ");\n"
      . "\$stmt->execute([\$documentId, \$_SESSION['user_id']]);\n"
      . "if (!\$doc) { http_response_code(403); }"
  );
  ?>

  <section class="explain">
    <h2>Step-by-step guide</h2>
    <ol>
      <li>Select Alice (standard user) and note that her own documents are <code>#1</code> and <code>#3</code>.</li>
      <li>In Vulnerable mode, open <code>?id=2</code> (Bob) or <code>?id=5</code> (Admin) and observe unauthorized read and write access.</li>
      <li>Switch to Fixed mode with the same ID: the server denies access with HTTP <code>403</code>.</li>
      <li>Switch identity to Bob and confirm he can access <code>#2</code> and <code>#4</code>, but not <code>#1</code>.</li>
    </ol>
  </section>

  <aside class="notice">
    <strong>Best practice:</strong> enforce ownership checks on every read, update, and delete query on the server. Non-sequential UUIDs reduce enumeration, but never replace server-side authorization.
  </aside>
<?php vl_footer(); ?>
