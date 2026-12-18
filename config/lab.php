<?php
declare(strict_types=1);

/**
 * Basic lab guardrail: only allow requests originating from localhost.
 * This does not replace host or VM network isolation.
 */
$remoteAddress = $_SERVER['REMOTE_ADDR'] ?? '';

if (!in_array($remoteAddress, ['127.0.0.1', '::1'], true)) {
    http_response_code(403);
    exit('VulnerableLab can only be accessed from localhost.');
}

if (session_status() !== PHP_SESSION_ACTIVE) {
    ini_set('session.use_strict_mode', '1');
    session_start();
}
