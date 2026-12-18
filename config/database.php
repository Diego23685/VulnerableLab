<?php
declare(strict_types=1);

require_once __DIR__ . '/lab.php';
require_once __DIR__ . '/schema.php';

$host = '127.0.0.1';
$db   = 'vulnerablelab';
$user = 'root';
$pass = 'admin'; // Often empty by default in Laragon; update if you configured a different password.

$dsn = "mysql:host={$host};dbname={$db};charset=utf8mb4";

try {
    $pdo = new PDO($dsn, $user, $pass, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ]);
    vl_ensure_schema($pdo);
} catch (PDOException $e) {
    http_response_code(500);
    // Do not expose internal connection details to the browser.
    exit('Could not connect to the database. Check config/database.php and the SQL import.');
}
