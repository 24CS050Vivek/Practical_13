<?php
// register.php
require_once 'pdo.php';

$errors = [];
$success = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Basic trimming
    $username = trim($_POST['username'] ?? '');
    $email    = trim($_POST['email'] ?? '');
    $password = $_POST['password'] ?? '';
    $confirm  = $_POST['confirm_password'] ?? '';

    // ======= Server-side validation =======
    if ($username === '') {
        $errors[] = "Username is required.";
    } elseif (!preg_match('/^[A-Za-z0-9_]{3,30}$/', $username)) {
        // only letters, numbers, underscore; length 3-30
        $errors[] = "Username must be 3-30 chars and only letters, numbers, underscore.";
    }

    if ($email === '') {
        $errors[] = "Email is required.";
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = "Invalid email address.";
    }

    if ($password === '') {
        $errors[] = "Password is required.";
    } elseif (strlen($password) < 8) {
        $errors[] = "Password must be at least 8 characters.";
    }
    // optional: more password rules (uppercase, digit, special char)
    if ($password !== $confirm) {
        $errors[] = "Passwords do not match.";
    }

    // If no validation errors, proceed
    if (empty($errors)) {
        // Sanitize for storage where needed (username/email already validated)
        $username_db = $username;
        $email_db = $email;

        // Check duplicates
        $stmt = $pdo->prepare("SELECT id FROM users WHERE username = :u OR email = :e LIMIT 1");
        $stmt->execute([':u' => $username_db, ':e' => $email_db]);
        if ($stmt->fetch()) {
            $errors[] = "Username or email already taken.";
        } else {
            // Hash the password using default algorithm (bcrypt/argon2 where available)
            $hash = password_hash($password, PASSWORD_DEFAULT);
            if ($hash === false) {
                $errors[] = "Password hashing failed. Try again.";
            } else {
                // Insert safely via prepared statement
                $insert = $pdo->prepare("INSERT INTO users (username, email, password_hash) VALUES (:u, :e, :p)");
                $insert->execute([':u' => $username_db, ':e' => $email_db, ':p' => $hash]);
                $success = true;
            }
        }
    }
}
?>

<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Register</title>
  <style>
    body{font-family: Arial; background:#f4f6f8; padding:30px;}
    .box{width:360px;margin:0 auto;background:#fff;padding:20px;border-radius:8px;box-shadow:0 4px 12px rgba(0,0,0,0.06);}
    input{width:100%;padding:8px;margin:8px 0;border:1px solid #ccc;border-radius:6px;}
    .err{background:#fdecea;color:#7a1f1f;padding:8px;border-radius:6px;margin-bottom:10px;}
    .ok{background:#eaf7ea;color:#1f7a2f;padding:8px;border-radius:6px;margin-bottom:10px;}
    button{width:100%;padding:10px;background:#007bff;color:#fff;border:none;border-radius:6px;cursor:pointer;}
  </style>
  <script>
    // Minimal client-side validation before submit (improves UX)
    function validateForm() {
      const u = document.getElementById('username').value.trim();
      const e = document.getElementById('email').value.trim();
      const p = document.getElementById('password').value;
      const c = document.getElementById('confirm_password').value;
      let msgs = [];
      if (!/^[A-Za-z0-9_]{3,30}$/.test(u)) msgs.push("Username 3-30 chars (letters, numbers, underscore).");
      if (!/^\S+@\S+\.\S+$/.test(e)) msgs.push("Enter a valid email.");
      if (p.length < 8) msgs.push("Password must be 8+ chars.");
      if (p !== c) msgs.push("Passwords must match.");
      if (msgs.length) {
        alert(msgs.join("\n"));
        return false;
      }
      return true;
    }
  </script>
</head>
<body>
  <div class="box">
    <h3>Register</h3>

    <?php if ($success): ?>
      <div class="ok">Registration successful — you can now <a href="login.php">login</a>.</div>
    <?php endif; ?>

    <?php if (!empty($errors)): ?>
      <div class="err"><?= implode("<br>", array_map('htmlspecialchars', $errors)) ?></div>
    <?php endif; ?>

    <form method="post" onsubmit="return validateForm();">
      <input id="username" name="username" placeholder="Username" required value="<?= htmlspecialchars($_POST['username'] ?? '') ?>">
      <input id="email" name="email" type="email" placeholder="Email" required value="<?= htmlspecialchars($_POST['email'] ?? '') ?>">
      <input id="password" name="password" type="password" placeholder="Password" required>
      <input id="confirm_password" name="confirm_password" type="password" placeholder="Confirm Password" required>
      <!-- For extra: add CAPTCHA field here (see notes below) -->
      <button type="submit">Register</button>
    </form>
  </div>
</body>
</html>
