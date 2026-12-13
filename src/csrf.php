<?php
declare(strict_types=1);

/**
 * ITCS333 A6 starter — implement CSRF token helpers.
 * A token is stored in the session and required on state-changing POSTs.
 */

function csrf_token(): string
{
    // Start the session if it is not active
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_start();    }

    // Create a token if it does not exist
    if (!isset($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }

    // Return the token
    return $_SESSION['csrf_token'];
}

function csrf_validate(?string $token): bool
{
    // Start the session if it is not active
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_start();    }

    // Check if the token is valid
    return $token !== null
        && isset($_SESSION['csrf_token'])
        && hash_equals($_SESSION['csrf_token'], $token);
}