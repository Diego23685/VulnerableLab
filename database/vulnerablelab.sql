CREATE DATABASE IF NOT EXISTS vulnerablelab
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE vulnerablelab;

-- 1. Fictional accounts for the SQL Injection module (and demos)
-- Demo password for all fictional accounts: Lab123!
DROP TABLE IF EXISTS usuarios_demo;
CREATE TABLE usuarios_demo (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    nombre VARCHAR(100) NOT NULL,
    correo VARCHAR(150) NOT NULL UNIQUE,
    password_plain_demo VARCHAR(100) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO usuarios_demo (nombre, correo, password_plain_demo, password_hash) VALUES
(
    'Demo Administrator',
    'admin@lab.local',
    'Lab123!',
    '$2y$12$qGyN76Bqx8LM3KrVJPrBtuBNBbfjCtuAdK4XQTRn9kxktlUvA.4Wm'
),
(
    'Alice Analyst',
    'alice@lab.local',
    'Lab123!',
    '$2y$12$qGyN76Bqx8LM3KrVJPrBtuBNBbfjCtuAdK4XQTRn9kxktlUvA.4Wm'
),
(
    'Bob Developer',
    'bob@lab.local',
    'Lab123!',
    '$2y$12$qGyN76Bqx8LM3KrVJPrBtuBNBbfjCtuAdK4XQTRn9kxktlUvA.4Wm'
);

-- 2. Fictional catalog for SQLi search/extraction practice
DROP TABLE IF EXISTS sqli_products;
CREATE TABLE sqli_products (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    sku VARCHAR(30) NOT NULL UNIQUE,
    name VARCHAR(120) NOT NULL,
    category VARCHAR(60) NOT NULL,
    price DECIMAL(10,2) NOT NULL,
    description TEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO sqli_products (sku, name, category, price, description) VALUES
('SEC-101', 'Mini Training Firewall', 'Networking', 149.00, 'Lab appliance for packet-filtering exercises.'),
('SEC-102', 'Demo FIDO2 Hardware Key', 'Authentication', 55.00, 'Fictional physical token for MFA practice.'),
('SEC-103', 'OWASP Top 10 Field Guide', 'Books', 29.50, 'Educational handbook on common web vulnerabilities.'),
('SEC-104', 'USB Traffic Analyzer', 'Hardware', 89.90, 'Diagnostic adapter for isolated local networks.'),
('SEC-105', 'Local Scanner License', 'Software', 199.00, 'Fictional auditing tool for test environments.');

-- 3. Comments table for Stored XSS practice
CREATE TABLE IF NOT EXISTS xss_comments (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    content TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Simulated identities for IDOR, Broken Access Control, and CSRF
DROP TABLE IF EXISTS lab_users;
CREATE TABLE lab_users (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(60) NOT NULL UNIQUE,
    role VARCHAR(30) NOT NULL DEFAULT 'user'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO lab_users (id, username, role) VALUES
(1, 'Alice', 'user'),
(2, 'Bob', 'user'),
(3, 'Admin', 'admin');

-- 5. Fictional documents for the IDOR lab
DROP TABLE IF EXISTS lab_documents;
CREATE TABLE lab_documents (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    title VARCHAR(150) NOT NULL,
    content TEXT NOT NULL,
    owner_id INT UNSIGNED NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO lab_documents (id, title, content, owner_id) VALUES
(1, 'Invoice #2026-001 (Alice)', 'Consulting services summary for Alice. Fictional amount: $420.00. Status: Paid.', 1),
(2, 'Mock Medical Report (Bob)', 'Private document owned by Bob. Fictional general checkup result: cleared. Internal code: LAB-BOB-882.', 2),
(3, 'Project Notes (Alice)', 'Internal draft by Alice covering quarterly OWASP control review items.', 1),
(4, 'Vendor Agreement (Bob)', 'Fictional confidential agreement managed by Bob. Auto-renewal clause: 12 months.', 2),
(5, 'Confidential Internal Audit (Admin)', 'Admin-only report. Fictional finding: backup token rotated on 03/01. Internal use only.', 3);

-- 6. Simulated settings for CSRF and Broken Access Control
DROP TABLE IF EXISTS lab_settings;
CREATE TABLE lab_settings (
    setting_name VARCHAR(80) PRIMARY KEY,
    setting_value VARCHAR(255) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO lab_settings (setting_name, setting_value) VALUES
('maintenance_mode', 'off'),
('alert_email', 'security@lab.local');

-- 7. Simulated audit logs for Broken Access Control and CSRF
DROP TABLE IF EXISTS lab_audit_logs;
CREATE TABLE lab_audit_logs (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    actor VARCHAR(80) NOT NULL,
    action VARCHAR(120) NOT NULL,
    details TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO lab_audit_logs (actor, action, details) VALUES
('Admin', 'INIT', 'VulnerableLab environment initialized on localhost.'),
('Admin', 'ACCESS_POLICY', 'Role review: only Admin can access the administrative console.'),
('Alice', 'DOC_READ', 'Authorized read of document #1.');
