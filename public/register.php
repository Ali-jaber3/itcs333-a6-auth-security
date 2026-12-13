<?php
declare(strict_types=1);
// ITCS333 A6 starter — registration page. See README rubric.
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

// TODO: on POST validate CSRF + fields, create the user with a HASHED password,
//       then redirect to login.php. On GET render the form (include a CSRF token field).


if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // Validate the CSRF token
    $token = $_POST['csrf_token'] ?? null;

    if (!is_string($token) || !csrf_validate($token)) {
        http_response_code(403);
        exit('Invalid CSRF token');
    }

    // Get the username and password
    $username = $_POST['username'] ?? '';
    $password = $_POST['password'] ?? '';

    // Check the required fields
    if (!is_string($username) || !is_string($password)
        || trim($username) === '' || $password === '') {
        http_response_code(400);
        exit('Username and password are required');
    }

    // Create the user
    if (user_create(trim($username), $password)) {
        header('Location: login.php');
        exit;
    }

    // Show an error if registration fails
    http_response_code(400);
    exit('Registration failed');
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <form method="post" action="register.php">
    <!-- Add CSRF token to the registration form -->
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">


    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
</body></html>
