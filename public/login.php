<?php
declare(strict_types=1);
// ITCS333 A6 starter — login page. See README rubric.
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

// TODO: on POST validate CSRF, verify credentials (password_verify),
//       REGENERATE the session id, store the user id in the session,
//       then redirect to dashboard.php. On GET render the form (CSRF field).



if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // Validate the CSRF token
    $token = $_POST['csrf_token'] ?? null;

    if (!is_string($token) || !csrf_validate($token)) {
        http_response_code(403);
        exit('Invalid CSRF token');    }

    // Get the username and password
    $username = $_POST['username'] ?? '';
    $password = $_POST['password'] ?? '';

    // Check the required fields
    if (!is_string($username) || !is_string($password)  || trim($username) === '' || $password === '') {
        http_response_code(400);
        exit('Username and password are required');    }

    // Find the user
    $user = user_find(trim($username));

    // Check the password
    if ($user === null || !password_verify($password, $user['password_hash'])) {
        http_response_code(401);
        exit('Invalid username or password');    }
    // Regenerate the session ID
    session_regenerate_id(true);

    // Save user information in the session
    $_SESSION['user_id'] = $user['id'];
    $_SESSION['username'] = $user['username'];

    // Redirect to the dashboard
    header('Location: dashboard.php');
    exit;
}


?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h1>Login</h1>
  <form method="post" action="login.php">

    <!-- Add CSRF token to the login form -->
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Login</button>
  </form>
</body></html>
