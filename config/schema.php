<?php
declare(strict_types=1);

/**
 * Bootstraps missing lab tables and minimal fictional seed data
 * without overwriting existing user tables.
 */
function vl_ensure_schema(PDO $pdo): void
{
    static $initialized = false;
    if ($initialized) {
        return;
    }
    $initialized = true;

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS usuarios_demo (
            id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            nombre VARCHAR(100) NOT NULL,
            correo VARCHAR(150) NOT NULL UNIQUE,
            password_plain_demo VARCHAR(100) NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS xss_comments (
            id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS lab_users (
            id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(60) NOT NULL UNIQUE,
            role VARCHAR(30) NOT NULL DEFAULT 'user'
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS lab_documents (
            id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            title VARCHAR(150) NOT NULL,
            content TEXT NOT NULL,
            owner_id INT UNSIGNED NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS lab_settings (
            setting_name VARCHAR(80) PRIMARY KEY,
            setting_value VARCHAR(255) NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS sqli_products (
            id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            sku VARCHAR(30) NOT NULL UNIQUE,
            name VARCHAR(120) NOT NULL,
            category VARCHAR(60) NOT NULL,
            price DECIMAL(10,2) NOT NULL,
            description TEXT NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS lab_audit_logs (
            id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            actor VARCHAR(80) NOT NULL,
            action VARCHAR(120) NOT NULL,
            details TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ");

    // Seed usuarios_demo if empty (verified bcrypt hash for 'Lab123!')
    $demoHash = '$2y$12$qGyN76Bqx8LM3KrVJPrBtuBNBbfjCtuAdK4XQTRn9kxktlUvA.4Wm';
    $countDemo = (int) $pdo->query('SELECT COUNT(*) FROM usuarios_demo')->fetchColumn();
    if ($countDemo === 0) {
        $stmt = $pdo->prepare(
            'INSERT INTO usuarios_demo (nombre, correo, password_plain_demo, password_hash)
             VALUES (?, ?, ?, ?)'
        );
        $stmt->execute(['Demo Administrator', 'admin@lab.local', 'Lab123!', $demoHash]);
        $stmt->execute(['Alice Analyst', 'alice@lab.local', 'Lab123!', $demoHash]);
        $stmt->execute(['Bob Developer', 'bob@lab.local', 'Lab123!', $demoHash]);
    }

    // Seed lab_users if empty
    $countUsers = (int) $pdo->query('SELECT COUNT(*) FROM lab_users')->fetchColumn();
    if ($countUsers === 0) {
        $stmt = $pdo->prepare('INSERT INTO lab_users (id, username, role) VALUES (?, ?, ?)');
        $stmt->execute([1, 'Alice', 'user']);
        $stmt->execute([2, 'Bob', 'user']);
        $stmt->execute([3, 'Admin', 'admin']);
    }

    // Seed lab_documents if empty
    $countDocs = (int) $pdo->query('SELECT COUNT(*) FROM lab_documents')->fetchColumn();
    if ($countDocs === 0) {
        $stmt = $pdo->prepare('INSERT INTO lab_documents (id, title, content, owner_id) VALUES (?, ?, ?, ?)');
        $stmt->execute([
            1,
            'Invoice #2026-001 (Alice)',
            'Consulting services summary for Alice. Fictional amount: $420.00. Status: Paid.',
            1,
        ]);
        $stmt->execute([
            2,
            'Mock Medical Report (Bob)',
            'Private document owned by Bob. Fictional general checkup result: cleared. Internal code: LAB-BOB-882.',
            2,
        ]);
        $stmt->execute([
            3,
            'Project Notes (Alice)',
            'Internal draft by Alice covering quarterly OWASP control review items.',
            1,
        ]);
        $stmt->execute([
            4,
            'Vendor Agreement (Bob)',
            'Fictional confidential agreement managed by Bob. Auto-renewal clause: 12 months.',
            2,
        ]);
        $stmt->execute([
            5,
            'Confidential Internal Audit (Admin)',
            'Admin-only report. Fictional finding: backup token rotated on 03/01. Internal use only.',
            3,
        ]);
    }

    // Seed missing lab_settings without duplicating
    $ensureSetting = static function (string $name, string $defaultValue) use ($pdo): void {
        $check = $pdo->prepare('SELECT COUNT(*) FROM lab_settings WHERE setting_name = ?');
        $check->execute([$name]);
        if ((int) $check->fetchColumn() === 0) {
            $ins = $pdo->prepare('INSERT INTO lab_settings (setting_name, setting_value) VALUES (?, ?)');
            $ins->execute([$name, $defaultValue]);
        }
    };
    $ensureSetting('maintenance_mode', 'off');
    $ensureSetting('alert_email', 'security@lab.local');

    // Seed sqli_products if empty
    $countProducts = (int) $pdo->query('SELECT COUNT(*) FROM sqli_products')->fetchColumn();
    if ($countProducts === 0) {
        $stmt = $pdo->prepare(
            'INSERT INTO sqli_products (sku, name, category, price, description) VALUES (?, ?, ?, ?, ?)'
        );
        $products = [
            ['SEC-101', 'Mini Training Firewall', 'Networking', 149.00, 'Lab appliance for packet-filtering exercises.'],
            ['SEC-102', 'Demo FIDO2 Hardware Key', 'Authentication', 55.00, 'Fictional physical token for MFA practice.'],
            ['SEC-103', 'OWASP Top 10 Field Guide', 'Books', 29.50, 'Educational handbook on common web vulnerabilities.'],
            ['SEC-104', 'USB Traffic Analyzer', 'Hardware', 89.90, 'Diagnostic adapter for isolated local networks.'],
            ['SEC-105', 'Local Scanner License', 'Software', 199.00, 'Fictional auditing tool for test environments.'],
        ];
        foreach ($products as $p) {
            $stmt->execute($p);
        }
    }

    // Seed lab_audit_logs if empty
    $countLogs = (int) $pdo->query('SELECT COUNT(*) FROM lab_audit_logs')->fetchColumn();
    if ($countLogs === 0) {
        $stmt = $pdo->prepare('INSERT INTO lab_audit_logs (actor, action, details) VALUES (?, ?, ?)');
        $stmt->execute(['Admin', 'INIT', 'VulnerableLab environment initialized on localhost.']);
        $stmt->execute(['Admin', 'ACCESS_POLICY', 'Role review: only Admin can access the administrative console.']);
        $stmt->execute(['Alice', 'DOC_READ', 'Authorized read of document #1.']);
    }
}
