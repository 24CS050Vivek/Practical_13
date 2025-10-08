<?php
// login.php
session_start();
require_once 'pdo.php';

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    if ($username === '' || $password === '') {
        $error = "Enter username and password.";
    } else {
        $stmt = $pdo->prepare("SELECT id, username, password_hash FROM users WHERE username = :u LIMIT 1");
        $stmt->execute([':u' => $username]);
        $user = $stmt->fetch();

        if ($user && password_verify($password, $user['password_hash'])) {
            // Regenerate session id to prevent session fixation
            session_regenerate_id(true);
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['username'] = $user['username'];
            // optionally: $_SESSION['last_activity'] = time();

            header('Location: dashboard.php');
            exit;
        } else {
            $error = "Invalid credentials.";
        }
    }
}
?>

<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Login</title>
  <style> /* simple styling */ body{font-family:Arial;background:#f4f6f8;padding:30px} .box{width:360px;margin:0 auto;background:#fff;padding:20px;border-radius:8px;box-shadow:0 4px 12px rgba(0,0,0,0.06)} input{width:100%;padding:8px;margin:8px 0;border:1px solid #ccc;border-radius:6px} button{width:100%;padding:10px;background:#007bff;color:#fff;border:none;border-radius:6px;cursor:pointer} .err{background:#fdecea;color:#7a1f1f;padding:8px;border-radius:6px;margin-bottom:10px}</style>
</head>
<body>
  <div class="box">
    <h3>Login</h3>
    <?php if ($error): ?><div class="err"><?= htmlspecialchars($error) ?></div><?php endif; ?>
    <form method="post">
      <input name="username" placeholder="Username" required value="<?= htmlspecialchars($_POST['username'] ?? '') ?>">
      <input name="password" type="password" placeholder="Password" required>
      <button type="submit">Login</button>
    </form>
    <p style="margin-top:10px">Don't have account? <a href="register.php">Register</a></p>
  </div>
</body>
</html>
