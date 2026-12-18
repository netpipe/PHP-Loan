<?php
declare(strict_types=1);

/*
|--------------------------------------------------------------------------
| Loan Depot v2 - single-file PHP + SQLite encrypted demo
|--------------------------------------------------------------------------
| Features:
| - User accounts
| - Credits
| - User-to-user loans
| - Loan description
| - Collateral / items that may ship instead of repayment
| - Weighted ratings based on feedback quality of the rating user
| - Admin automatic lending for high-rated users
| - Money pooling:
|   - Drop shipping pools
|   - High-interest bond pools
| - Confirm prompt before funding
| - Confirm password on registration
|
| Security notes:
| - This encrypts the SQLite database file at rest with AES-256-GCM.
| - It decrypts to a temporary SQLite file during the request.
| - Use HTTPS in production.
| - For true encrypted SQLite, consider SQLCipher.
|--------------------------------------------------------------------------
*/

define('APP_SECRET', 'CHANGE_ME_TO_A_LONG_RANDOM_SECRET');
define('DATA_DIR', __DIR__ . '/loan_depot_data');
define('STARTING_CREDITS', 1000);          // default for new accounts; change it any time in Admin (real site: 0)
define('ADMIN_STARTING_CREDITS', 1000000);  // the first account (admin) only - set to 0 BEFORE installing the real site
define('FORCE_HTTPS', false);               // true: every http:// request is redirected to https:// (+ HSTS, secure cookies)

if (!function_exists('openssl_encrypt') || !function_exists('openssl_decrypt')) {
    exit('OpenSSL extension is required.');
}

/*
|--------------------------------------------------------------------------
| Encryption helpers
|--------------------------------------------------------------------------
*/

function encrypt_file(string $src, string $dst, string $key): void
{
    $plain = file_get_contents($src);
    if ($plain === false) {
        throw new RuntimeException('Could not read database file.');
    }

    $iv = random_bytes(12);
    $tag = '';

    $cipher = openssl_encrypt(
        $plain,
        'aes-256-gcm',
        $key,
        OPENSSL_RAW_DATA,
        $iv,
        $tag
    );

    if ($cipher === false) {
        throw new RuntimeException('Encryption failed.');
    }

    $payload = json_encode([
        'v' => 1,
        'iv' => base64_encode($iv),
        'tag' => base64_encode($tag),
        'data' => base64_encode($cipher),
    ], JSON_UNESCAPED_SLASHES);

    if ($payload === false) {
        throw new RuntimeException('Could not encode encrypted payload.');
    }

    if (file_put_contents($dst, $payload, LOCK_EX) === false) {
        throw new RuntimeException('Could not write encrypted database.');
    }

    @chmod($dst, 0600);
}

function decrypt_file(string $src, string $dst, string $key): void
{
    $raw = file_get_contents($src);
    if ($raw === false) {
        throw new RuntimeException('Could not read encrypted database.');
    }

    $meta = json_decode($raw, true);
    if (!is_array($meta) || !isset($meta['v'], $meta['iv'], $meta['tag'], $meta['data'])) {
        throw new RuntimeException('Invalid encrypted database format.');
    }

    $iv = base64_decode((string)$meta['iv'], true);
    $tag = base64_decode((string)$meta['tag'], true);
    $data = base64_decode((string)$meta['data'], true);

    if ($iv === false || $tag === false || $data === false) {
        throw new RuntimeException('Invalid encrypted database encoding.');
    }

    $plain = openssl_decrypt(
        $data,
        'aes-256-gcm',
        $key,
        OPENSSL_RAW_DATA,
        $iv,
        $tag
    );

    if ($plain === false) {
        throw new RuntimeException('Decryption failed. Wrong APP_SECRET or corrupted file.');
    }

    if (file_put_contents($dst, $plain, LOCK_EX) === false) {
        throw new RuntimeException('Could not write temporary database.');
    }
}

/*
|--------------------------------------------------------------------------
| Database helpers
|--------------------------------------------------------------------------
*/

function db(): PDO
{
    if (empty($GLOBALS['DB'])) {
        throw new RuntimeException('Database is not ready.');
    }

    return $GLOBALS['DB'];
}

function column_exists(PDO $pdo, string $table, string $column): bool
{
    $st = $pdo->query("PRAGMA table_info(" . $table . ")");
    $rows = $st->fetchAll(PDO::FETCH_ASSOC);

    foreach ($rows as $row) {
        if (($row['name'] ?? '') === $column) {
            return true;
        }
    }

    return false;
}

function init_schema(PDO $pdo): void
{
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            pass_hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0,
            credits INTEGER NOT NULL DEFAULT 0,
            rating_sum INTEGER NOT NULL DEFAULT 0,
            rating_count INTEGER NOT NULL DEFAULT 0,
            rating_weighted_sum REAL NOT NULL DEFAULT 0,
            rating_weight_total REAL NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS loans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            borrower_id INTEGER NOT NULL REFERENCES users(id),
            lender_id INTEGER REFERENCES users(id),
            amount INTEGER NOT NULL,
            interest_pct REAL NOT NULL DEFAULT 0,
            due_at INTEGER NOT NULL,
            description TEXT NOT NULL,
            collateral TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'open',
            created_at INTEGER NOT NULL,
            repaid_at INTEGER,
            defaulted_at INTEGER
        );

        CREATE TABLE IF NOT EXISTS ratings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            loan_id INTEGER NOT NULL REFERENCES loans(id),
            rater_id INTEGER NOT NULL REFERENCES users(id),
            rated_id INTEGER NOT NULL REFERENCES users(id),
            stars INTEGER NOT NULL,
            weight REAL NOT NULL DEFAULT 1,
            comment TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL,
            UNIQUE(loan_id, rater_id, rated_id)
        );

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS pools (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            creator_id INTEGER NOT NULL REFERENCES users(id),
            title TEXT NOT NULL,
            type TEXT NOT NULL CHECK(type IN ('drop_shipping', 'bond')),
            description TEXT NOT NULL,
            target_amount INTEGER NOT NULL,
            raised_amount INTEGER NOT NULL DEFAULT 0,
            interest_pct REAL NOT NULL DEFAULT 0,
            term_days INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'open',
            created_at INTEGER NOT NULL,
            activated_at INTEGER,
            matures_at INTEGER,
            matured_at INTEGER
        );

        CREATE TABLE IF NOT EXISTS investments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pool_id INTEGER NOT NULL REFERENCES pools(id),
            user_id INTEGER NOT NULL REFERENCES users(id),
            amount INTEGER NOT NULL,
            created_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_loans_status ON loans(status);
        CREATE INDEX IF NOT EXISTS idx_loans_borrower ON loans(borrower_id);
        CREATE INDEX IF NOT EXISTS idx_loans_lender ON loans(lender_id);
        CREATE INDEX IF NOT EXISTS idx_ratings_loan ON ratings(loan_id);
        CREATE INDEX IF NOT EXISTS idx_pools_status ON pools(status);
        CREATE INDEX IF NOT EXISTS idx_investments_pool ON investments(pool_id);
        CREATE INDEX IF NOT EXISTS idx_investments_user ON investments(user_id);

        INSERT OR IGNORE INTO settings (key, value) VALUES
            ('auto_enabled', '0'),
            ('auto_min_rating', '4.8'),
            ('auto_min_count', '3'),
            ('auto_max_amount', '2500'),
            ('auto_max_interest', '25'),
            ('auto_admin_id', '0');
    ");

    // Settings added by the ratings / pools update (existing values are kept).
    $pdo->exec("
        INSERT OR IGNORE INTO settings (key, value) VALUES
            ('pools_enabled', '1'),
            ('rate_min_loan', '100'),
            ('rate_min_credits', '1500'),
            ('rate_min_age_days', '7'),
            ('rate_prior_weight', '1'),
            ('auto_min_weight', '9'),
            ('rating_comments', '1');
    ");
    $pdo->prepare("INSERT OR IGNORE INTO settings (key, value) VALUES ('starting_credits', ?)")->execute([(string)STARTING_CREDITS]);

    if (!column_exists($pdo, 'ratings', 'counted')) {
        $pdo->exec("ALTER TABLE ratings ADD COLUMN counted INTEGER NOT NULL DEFAULT 1");
        $pdo->exec("ALTER TABLE ratings ADD COLUMN note TEXT NOT NULL DEFAULT ''");
    }

    // Credits a pool is holding itself. New pools hand the raised credits to their creator when they activate;
    // pools from the old version still hold everything their investors put in.
    if (!column_exists($pdo, 'pools', 'held_amount')) {
        $pdo->exec("ALTER TABLE pools ADD COLUMN held_amount INTEGER NOT NULL DEFAULT 0");
        $pdo->exec("UPDATE pools SET held_amount = raised_amount WHERE status IN ('open', 'active', 'failed')");
    }

    // Migrations for older versions.
    if (!column_exists($pdo, 'users', 'rating_weighted_sum')) {
        $pdo->exec("ALTER TABLE users ADD COLUMN rating_weighted_sum REAL NOT NULL DEFAULT 0");
    }

    if (!column_exists($pdo, 'users', 'rating_weight_total')) {
        $pdo->exec("ALTER TABLE users ADD COLUMN rating_weight_total REAL NOT NULL DEFAULT 0");
    }

    if (!column_exists($pdo, 'ratings', 'weight')) {
        $pdo->exec("ALTER TABLE ratings ADD COLUMN weight REAL NOT NULL DEFAULT 1");
    }

    if (column_exists($pdo, 'users', 'rating_sum') && column_exists($pdo, 'users', 'rating_count')) {
        $pdo->exec("
            UPDATE users
            SET rating_weighted_sum = COALESCE(rating_sum, 0),
                rating_weight_total = COALESCE(rating_count, 0)
            WHERE rating_count > 0
              AND COALESCE(rating_weight_total, 0) = 0
        ");
    }
}

/*
|--------------------------------------------------------------------------
| Utility helpers
|--------------------------------------------------------------------------
*/

function e(?string $value = ''): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

function url(array $params = []): string
{
    return '?' . http_build_query($params);
}

function redirect(string $location): void
{
    header('Location: ' . $location);
    exit;
}

function flash(?string $message = null): array
{
    if ($message !== null) {
        $_SESSION['flash'][] = $message;
        return [];
    }

    $messages = $_SESSION['flash'] ?? [];
    $_SESSION['flash'] = [];

    return $messages;
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }

    return $_SESSION['csrf'];
}

function csrf_field(): string
{
    return '<input type="hidden" name="csrf" value="' . e(csrf_token()) . '">';
}

function require_csrf(): void
{
    if (!isset($_POST['csrf'], $_SESSION['csrf']) || !hash_equals($_SESSION['csrf'], (string)$_POST['csrf'])) {
        http_response_code(419);
        exit('Invalid CSRF token.');
    }
}

/*
|--------------------------------------------------------------------------
| Auth / user helpers
|--------------------------------------------------------------------------
*/

function fetch_user(int $id): ?array
{
    $st = db()->prepare('SELECT * FROM users WHERE id = ? LIMIT 1');
    $st->execute([$id]);
    $user = $st->fetch(PDO::FETCH_ASSOC);

    return $user ?: null;
}

function fetch_user_by_name(string $username): ?array
{
    $st = db()->prepare('SELECT * FROM users WHERE username = ? LIMIT 1');
    $st->execute([$username]);
    $user = $st->fetch(PDO::FETCH_ASSOC);

    return $user ?: null;
}

function current_user(): ?array
{
    if (empty($_SESSION['user_id'])) {
        return null;
    }

    return fetch_user((int)$_SESSION['user_id']);
}

function require_user(): array
{
    $user = current_user();

    if (!$user) {
        flash('Please log in.');
        redirect(url(['page' => 'login']));
    }

    return $user;
}

function require_admin(): array
{
    $user = require_user();

    if (!$user['is_admin']) {
        flash('Admin access required.');
        redirect(url(['page' => 'dashboard']));
    }

    return $user;
}

function average_rating(array $user): float
{
    // Weighted average with a neutral starting point (3 stars, weight = rate_prior_weight).
    // Ratings from brand-new accounts weigh 0.05, so a handful of them can't drag anyone to 5.00:
    // it takes trusted feedback to move the average away from 3.
    static $prior = null;
    if ($prior === null) {
        $prior = 1.0;
        if (!empty($GLOBALS['DB'])) {
            $st = db()->prepare('SELECT value FROM settings WHERE key = ?');
            $st->execute(['rate_prior_weight']);
            $v = $st->fetchColumn();
            if ($v !== false) $prior = max(0.0, (float)$v);
        }
    }

    $totalWeight = (float)($user['rating_weight_total'] ?? 0);

    if ($totalWeight <= 0) {
        return 0.0;
    }

    return round(((float)($user['rating_weighted_sum'] ?? 0) + 3.0 * $prior) / ($totalWeight + $prior), 2);
}

function rating_label(array $user): string
{
    $avg = average_rating($user);

    return '★ ' . number_format($avg, 2) . ' (' . (int)$user['rating_count'] . ')';
}

function rater_weight(array $rater): float
{
    $count = (int)($rater['rating_count'] ?? 0);
    $avg = average_rating($rater);

    // New users have low influence.
    if ($count < 1) {
        return 0.05;
    }

    // Users with too little feedback history have reduced influence.
    if ($count < 3) {
        return 0.10;
    }

    // High-feedback users have much more influence.
    if ($avg >= 4.8) {
        return 3.0;
    }

    if ($avg >= 4.5) {
        return 2.0;
    }

    if ($avg >= 4.0) {
        return 1.0;
    }

    if ($avg >= 3.0) {
        return 0.25;
    }

    return 0.05;
}

function all_users(): array
{
    $st = db()->query("
        SELECT *
        FROM users
        ORDER BY rating_count DESC, rating_weighted_sum DESC, username
        LIMIT 500
    ");

    return $st->fetchAll(PDO::FETCH_ASSOC);
}

function all_admins(): array
{
    $st = db()->query("
        SELECT id, username
        FROM users
        WHERE is_admin = 1
        ORDER BY username
    ");

    return $st->fetchAll(PDO::FETCH_ASSOC);
}

/*
|--------------------------------------------------------------------------
| Settings helpers
|--------------------------------------------------------------------------
*/

function get_settings(): array
{
    $st = db()->query('SELECT key, value FROM settings');
    $rows = $st->fetchAll(PDO::FETCH_KEY_PAIR);

    return is_array($rows) ? $rows : [];
}

function set_setting(string $key, string $value): void
{
    $st = db()->prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)');
    $st->execute([$key, $value]);
}

/*
|--------------------------------------------------------------------------
| Loan helpers
|--------------------------------------------------------------------------
*/

function fetch_loan(int $id): ?array
{
    $st = db()->prepare('SELECT * FROM loans WHERE id = ? LIMIT 1');
    $st->execute([$id]);
    $loan = $st->fetch(PDO::FETCH_ASSOC);

    return $loan ?: null;
}

function fetch_loan_full(int $id): ?array
{
    $st = db()->prepare("
        SELECT
            l.*,
            b.username AS borrower_name,
            ld.username AS lender_name
        FROM loans l
        JOIN users b ON b.id = l.borrower_id
        LEFT JOIN users ld ON ld.id = l.lender_id
        WHERE l.id = ?
        LIMIT 1
    ");
    $st->execute([$id]);
    $loan = $st->fetch(PDO::FETCH_ASSOC);

    return $loan ?: null;
}

function all_loans(int $limit = 100): array
{
    $limit = max(1, min(500, $limit));

    $st = db()->query("
        SELECT
            l.*,
            b.username AS borrower_name,
            ld.username AS lender_name
        FROM loans l
        JOIN users b ON b.id = l.borrower_id
        LEFT JOIN users ld ON ld.id = l.lender_id
        ORDER BY l.id DESC
        LIMIT " . (int)$limit . "
    ");

    return $st->fetchAll(PDO::FETCH_ASSOC);
}

function total_due(array $loan): int
{
    $amount = (float)$loan['amount'];
    $interest = (float)$loan['interest_pct'];

    return (int)round($amount * (1 + ($interest / 100)));
}

function status_badge(string $status): string
{
    $classMap = [
        'open' => 'open',
        'active' => 'active',
        'repaid' => 'repaid',
        'defaulted' => 'defaulted',
        'cancelled' => 'cancelled',
        'matured' => 'repaid',
        'failed' => 'defaulted',
        'refunded' => 'cancelled',
    ];

    $class = $classMap[$status] ?? '';

    return '<span class="badge ' . e($class) . '">' . e(ucfirst($status)) . '</span>';
}

function add_credits(int $userId, int $amount): void
{
    $st = db()->prepare('UPDATE users SET credits = credits + ? WHERE id = ?');
    $st->execute([$amount, $userId]);
}

function fund_loan(int $loanId, int $lenderId): bool
{
    $pdo = db();

    try {
        $pdo->beginTransaction();

        $st = $pdo->prepare("
            SELECT *
            FROM loans
            WHERE id = ?
              AND status = 'open'
            LIMIT 1
        ");
        $st->execute([$loanId]);
        $loan = $st->fetch(PDO::FETCH_ASSOC);

        if (!$loan) {
            $pdo->rollBack();
            return false;
        }

        if ((int)$loan['borrower_id'] === $lenderId) {
            $pdo->rollBack();
            return false;
        }

        $st = $pdo->prepare('SELECT id, credits FROM users WHERE id = ? LIMIT 1');
        $st->execute([$lenderId]);
        $lender = $st->fetch(PDO::FETCH_ASSOC);

        if (!$lender || (int)$lender['credits'] < (int)$loan['amount']) {
            $pdo->rollBack();
            return false;
        }

        $st = $pdo->prepare('UPDATE users SET credits = credits - ? WHERE id = ? AND credits >= ?');
        $st->execute([(int)$loan['amount'], $lenderId, (int)$loan['amount']]);

        if ($st->rowCount() !== 1) {
            $pdo->rollBack();
            return false;
        }

        $st = $pdo->prepare('UPDATE users SET credits = credits + ? WHERE id = ?');
        $st->execute([(int)$loan['amount'], (int)$loan['borrower_id']]);

        $st = $pdo->prepare("
            UPDATE loans
            SET lender_id = ?, status = 'active'
            WHERE id = ? AND status = 'open'
        ");
        $st->execute([$lenderId, $loanId]);

        if ($st->rowCount() !== 1) {
            $pdo->rollBack();
            return false;
        }

        $pdo->commit();
        return true;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        return false;
    }
}

function repay_loan(int $loanId, int $borrowerId): bool
{
    $pdo = db();

    try {
        $pdo->beginTransaction();

        $st = $pdo->prepare("
            SELECT *
            FROM loans
            WHERE id = ?
              AND borrower_id = ?
              AND status = 'active'
            LIMIT 1
        ");
        $st->execute([$loanId, $borrowerId]);
        $loan = $st->fetch(PDO::FETCH_ASSOC);

        if (!$loan) {
            $pdo->rollBack();
            return false;
        }

        $total = total_due($loan);

        $st = $pdo->prepare('UPDATE users SET credits = credits - ? WHERE id = ? AND credits >= ?');
        $st->execute([$total, $borrowerId, $total]);

        if ($st->rowCount() !== 1) {
            $pdo->rollBack();
            return false;
        }

        if (!empty($loan['lender_id'])) {
            $st = $pdo->prepare('UPDATE users SET credits = credits + ? WHERE id = ?');
            $st->execute([$total, (int)$loan['lender_id']]);
        }

        $st = $pdo->prepare("
            UPDATE loans
            SET status = 'repaid', repaid_at = ?
            WHERE id = ? AND status = 'active'
        ");
        $st->execute([time(), $loanId]);

        if ($st->rowCount() !== 1) {
            $pdo->rollBack();
            return false;
        }

        $pdo->commit();
        return true;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        return false;
    }
}

function default_loan(int $loanId, int $actorId, bool $actorIsAdmin): bool
{
    $pdo = db();

    try {
        $pdo->beginTransaction();

        $st = $pdo->prepare("
            SELECT *
            FROM loans
            WHERE id = ?
              AND status = 'active'
            LIMIT 1
        ");
        $st->execute([$loanId]);
        $loan = $st->fetch(PDO::FETCH_ASSOC);

        if (!$loan) {
            $pdo->rollBack();
            return false;
        }

        $isLender = ((int)$loan['lender_id'] === $actorId);

        if (!$isLender && !$actorIsAdmin) {
            $pdo->rollBack();
            return false;
        }

        if (!$actorIsAdmin && (int)$loan['due_at'] > time()) {
            $pdo->rollBack();
            return false;
        }

        $st = $pdo->prepare("
            UPDATE loans
            SET status = 'defaulted', defaulted_at = ?
            WHERE id = ? AND status = 'active'
        ");
        $st->execute([time(), $loanId]);

        if ($st->rowCount() !== 1) {
            $pdo->rollBack();
            return false;
        }

        $pdo->commit();
        return true;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        return false;
    }
}

function cancel_loan(int $loanId, int $borrowerId): bool
{
    $st = db()->prepare("
        UPDATE loans
        SET status = 'cancelled'
        WHERE id = ?
          AND borrower_id = ?
          AND status = 'open'
    ");
    $st->execute([$loanId, $borrowerId]);

    return $st->rowCount() === 1;
}

/*
|--------------------------------------------------------------------------
| Rating helpers
|--------------------------------------------------------------------------
*/

function hasRated(int $loanId, int $raterId, int $ratedId): bool
{
    $st = db()->prepare('
        SELECT COUNT(*)
        FROM ratings
        WHERE loan_id = ?
          AND rater_id = ?
          AND rated_id = ?
    ');
    $st->execute([$loanId, $raterId, $ratedId]);

    return (int)$st->fetchColumn() > 0;
}

/* Why a rating would not count (empty string = it counts). The rating and its comment are still saved. */
function rating_block_reason(array $loan, array $rater, int $ratedId): string
{
    $s = get_settings();
    $minLoan = (int)($s['rate_min_loan'] ?? 0);
    $minCredits = (int)($s['rate_min_credits'] ?? 0);
    $minAge = (int)($s['rate_min_age_days'] ?? 0);

    if ((int)$loan['amount'] < $minLoan) {
        return 'the loan is smaller than ' . $minLoan . ' credits';
    }

    if ((int)$rater['credits'] < $minCredits) {
        return 'you hold fewer than ' . $minCredits . ' credits';
    }

    if ((int)$rater['created_at'] > time() - $minAge * 86400) {
        return 'your account is younger than ' . $minAge . ' days';
    }

    $st = db()->prepare('SELECT 1 FROM ratings WHERE rater_id = ? AND rated_id = ? AND counted = 1 LIMIT 1');
    $st->execute([(int)$rater['id'], $ratedId]);

    if ($st->fetchColumn()) {
        return 'you already rated this user on another loan (only one rating per pair of accounts counts)';
    }

    return '';
}

/* returns '' when saved and counted, 'saved:<reason>' when saved but not counted, or 'dup' when already rated */
function add_rating(int $loanId, int $raterId, int $ratedId, int $stars, string $comment): string
{
    $pdo = db();

    try {
        $pdo->beginTransaction();

        $rater = fetch_user($raterId);
        $loan = fetch_loan($loanId);

        if (!$rater || !$loan) {
            $pdo->rollBack();
            return 'dup';
        }

        $reason = rating_block_reason($loan, $rater, $ratedId);
        $counted = $reason === '';
        $weight = $counted ? rater_weight($rater) : 0.0;

        $st = $pdo->prepare('
            INSERT OR IGNORE INTO ratings
                (loan_id, rater_id, rated_id, stars, weight, comment, created_at, counted, note)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ');
        $st->execute([$loanId, $raterId, $ratedId, $stars, $weight, $comment, time(), $counted ? 1 : 0, $reason]);

        if ($st->rowCount() !== 1) {
            $pdo->rollBack();
            return 'dup';
        }

        if ($counted) {
            $st = $pdo->prepare('
                UPDATE users
                SET rating_weighted_sum = rating_weighted_sum + ?,
                    rating_weight_total = rating_weight_total + ?,
                    rating_count = rating_count + 1
                WHERE id = ?
            ');
            $st->execute([$stars * $weight, $weight, $ratedId]);
        }

        $pdo->commit();
        return $counted ? '' : 'saved:' . $reason;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        return 'dup';
    }
}

function fetch_loan_ratings(int $loanId): array
{
    $st = db()->prepare('
        SELECT
            r.*,
            rater.username AS rater_name,
            rated.username AS rated_name
        FROM ratings r
        JOIN users rater ON rater.id = r.rater_id
        JOIN users rated ON rated.id = r.rated_id
        WHERE r.loan_id = ?
        ORDER BY r.id DESC
    ');
    $st->execute([$loanId]);

    return $st->fetchAll(PDO::FETCH_ASSOC);
}

/*
|--------------------------------------------------------------------------
| Automatic admin lending
|--------------------------------------------------------------------------
*/

function maybe_auto_fund(int $loanId): bool
{
    $settings = get_settings();

    if (($settings['auto_enabled'] ?? '0') !== '1') {
        return false;
    }

    $loan = fetch_loan($loanId);

    if (!$loan || $loan['status'] !== 'open') {
        return false;
    }

    $borrower = fetch_user((int)$loan['borrower_id']);

    if (!$borrower) {
        return false;
    }

    $minRating = (float)($settings['auto_min_rating'] ?? 5.0);
    $minCount = (int)($settings['auto_min_count'] ?? 0);
    $maxAmount = (int)($settings['auto_max_amount'] ?? 0);
    $maxInterest = (float)($settings['auto_max_interest'] ?? 0);

    if ((int)$borrower['rating_count'] < $minCount) {
        return false;
    }

    // trusted feedback: a few ratings from brand-new accounts add up to almost nothing here
    if ((float)$borrower['rating_weight_total'] < (float)($settings['auto_min_weight'] ?? 0)) {
        return false;
    }

    if (average_rating($borrower) < $minRating) {
        return false;
    }

    if ((int)$loan['amount'] > $maxAmount) {
        return false;
    }

    if ((float)$loan['interest_pct'] > $maxInterest) {
        return false;
    }

    $autoAdminId = (int)($settings['auto_admin_id'] ?? 0);

    if ($autoAdminId <= 0) {
        $st = db()->query('SELECT id FROM users WHERE is_admin = 1 ORDER BY id LIMIT 1');
        $autoAdminId = (int)$st->fetchColumn();
    }

    $admin = fetch_user($autoAdminId);

    if (!$admin || !$admin['is_admin']) {
        return false;
    }

    if ((int)$admin['id'] === (int)$borrower['id']) {
        return false;
    }

    if ((int)$admin['credits'] < (int)$loan['amount']) {
        return false;
    }

    return fund_loan($loanId, (int)$admin['id']);
}

function run_auto_lend(): int
{
    $st = db()->query("
        SELECT id
        FROM loans
        WHERE status = 'open'
        ORDER BY id
    ");

    $loanIds = $st->fetchAll(PDO::FETCH_COLUMN);
    $funded = 0;

    foreach ($loanIds as $loanId) {
        if (maybe_auto_fund((int)$loanId)) {
            $funded++;
        }
    }

    return $funded;
}

/*
|--------------------------------------------------------------------------
| Pool helpers
|--------------------------------------------------------------------------
*/

function pools_enabled(): bool
{
    return (get_settings()['pools_enabled'] ?? '1') === '1';
}

/* pools the user put credits into (still visible while pools are switched off) */
function user_has_pool_stake(int $userId, int $poolId = 0): bool
{
    $st = db()->prepare('SELECT 1 FROM investments WHERE user_id = ?' . ($poolId ? ' AND pool_id = ?' : '') . ' LIMIT 1');
    $st->execute($poolId ? [$userId, $poolId] : [$userId]);
    return (bool)$st->fetchColumn();
}

function pool_type_label(string $type): string
{
    return $type === 'bond' ? 'High-Interest Bond' : 'Drop Shipping Pool';
}

function all_pools(int $limit = 100): array
{
    $limit = max(1, min(500, $limit));

    $st = db()->query("
        SELECT
            p.*,
            u.username AS creator_name,
            (
                SELECT COUNT(DISTINCT i.user_id)
                FROM investments i
                WHERE i.pool_id = p.id
            ) AS investor_count
        FROM pools p
        JOIN users u ON u.id = p.creator_id
        ORDER BY p.id DESC
        LIMIT " . (int)$limit . "
    ");

    return $st->fetchAll(PDO::FETCH_ASSOC);
}

function fetch_pool(int $id): ?array
{
    $st = db()->prepare('SELECT * FROM pools WHERE id = ? LIMIT 1');
    $st->execute([$id]);
    $pool = $st->fetch(PDO::FETCH_ASSOC);

    return $pool ?: null;
}

function fetch_pool_full(int $id): ?array
{
    $st = db()->prepare("
        SELECT
            p.*,
            u.username AS creator_name
        FROM pools p
        JOIN users u ON u.id = p.creator_id
        WHERE p.id = ?
        LIMIT 1
    ");
    $st->execute([$id]);
    $pool = $st->fetch(PDO::FETCH_ASSOC);

    return $pool ?: null;
}

function pool_investors(int $poolId): array
{
    $st = db()->prepare('
        SELECT
            i.user_id,
            u.username,
            SUM(i.amount) AS total_amount,
            COUNT(i.id) AS investment_count
        FROM investments i
        JOIN users u ON u.id = i.user_id
        WHERE i.pool_id = ?
        GROUP BY i.user_id
        ORDER BY total_amount DESC
    ');
    $st->execute([$poolId]);

    return $st->fetchAll(PDO::FETCH_ASSOC);
}

function user_pool_total(int $poolId, int $userId): int
{
    $st = db()->prepare('
        SELECT COALESCE(SUM(amount), 0)
        FROM investments
        WHERE pool_id = ?
          AND user_id = ?
    ');
    $st->execute([$poolId, $userId]);

    return (int)$st->fetchColumn();
}

function invest_pool(int $poolId, int $userId, int $amount): bool
{
    $pdo = db();

    try {
        $pdo->beginTransaction();

        $st = $pdo->prepare("
            SELECT *
            FROM pools
            WHERE id = ?
              AND status = 'open'
            LIMIT 1
        ");
        $st->execute([$poolId]);
        $pool = $st->fetch(PDO::FETCH_ASSOC);

        if (!$pool) {
            $pdo->rollBack();
            return false;
        }

        $remaining = (int)$pool['target_amount'] - (int)$pool['raised_amount'];

        if ($amount <= 0 || $amount > $remaining) {
            $pdo->rollBack();
            return false;
        }

        $st = $pdo->prepare('UPDATE users SET credits = credits - ? WHERE id = ? AND credits >= ?');
        $st->execute([$amount, $userId, $amount]);

        if ($st->rowCount() !== 1) {
            $pdo->rollBack();
            return false;
        }

        $st = $pdo->prepare("
            UPDATE pools
            SET raised_amount = raised_amount + ?,
                held_amount = held_amount + ?
            WHERE id = ?
              AND status = 'open'
              AND raised_amount + ? <= target_amount
        ");
        $st->execute([$amount, $amount, $poolId, $amount]);

        if ($st->rowCount() !== 1) {
            $pdo->rollBack();
            return false;
        }

        $st = $pdo->prepare('
            INSERT INTO investments
                (pool_id, user_id, amount, created_at)
            VALUES (?, ?, ?, ?)
        ');
        $st->execute([$poolId, $userId, $amount, time()]);

        $newRaised = (int)$pool['raised_amount'] + $amount;

        if ($newRaised >= (int)$pool['target_amount']) {
            $maturesAt = time() + ((int)$pool['term_days'] * 86400);

            $st = $pdo->prepare("
                UPDATE pools
                SET status = 'active',
                    activated_at = ?,
                    matures_at = ?
                WHERE id = ?
                  AND status = 'open'
            ");
            $st->execute([time(), $maturesAt, $poolId]);

            // the pool is full: the raised credits go to its creator, who runs the drop-shipping / bond
            // and pays the investors back (plus interest) from their own balance at maturity
            if ($st->rowCount() === 1) {
                $st = $pdo->prepare('UPDATE users SET credits = credits + (SELECT held_amount FROM pools WHERE id = ?) WHERE id = ?');
                $st->execute([$poolId, (int)$pool['creator_id']]);
                $pdo->prepare('UPDATE pools SET held_amount = 0 WHERE id = ?')->execute([$poolId]);
            }
        }

        $pdo->commit();
        return true;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        return false;
    }
}

/* Pays a pool out. The money comes from what the pool still holds + the creator's balance: nothing is created.
   $toPay = the total to pay investors; returns '' on success or an error message. */
function pool_payout(PDO $pdo, array $pool, int $toPay, string $newStatus): string
{
    $raised = (int)$pool['raised_amount'];
    $held = max(0, (int)$pool['held_amount']);
    $fromCreator = max(0, $toPay - $held);

    if ($fromCreator > 0) {
        $st = $pdo->prepare('UPDATE users SET credits = credits - ? WHERE id = ? AND credits >= ?');
        $st->execute([$fromCreator, (int)$pool['creator_id'], $fromCreator]);

        if ($st->rowCount() !== 1) {
            $creator = fetch_user((int)$pool['creator_id']);
            return 'the pool creator (' . ($creator['username'] ?? '?') . ') has ' . number_format((int)($creator['credits'] ?? 0))
                . ' credits but this needs ' . number_format($fromCreator) . ' from them';
        }
    }

    if ($held > $toPay) {   // a pool that holds more than it pays out (refund of a partly paid pool): rest to the creator
        $pdo->prepare('UPDATE users SET credits = credits + ? WHERE id = ?')->execute([$held - $toPay, (int)$pool['creator_id']]);
    }

    $st = $pdo->prepare('SELECT user_id, SUM(amount) AS total_amount FROM investments WHERE pool_id = ? GROUP BY user_id ORDER BY user_id');
    $st->execute([(int)$pool['id']]);
    $investors = $st->fetchAll(PDO::FETCH_ASSOC);

    $paid = 0;
    $last = count($investors) - 1;

    foreach ($investors as $i => $investor) {
        // pro rata; the last investor gets the rounding remainder so exactly $toPay leaves the pool
        $share = $i === $last ? $toPay - $paid : (int)floor(((float)$investor['total_amount'] / $raised) * $toPay);
        $paid += $share;

        if ($share > 0) {
            $pdo->prepare('UPDATE users SET credits = credits + ? WHERE id = ?')->execute([$share, (int)$investor['user_id']]);
        }
    }

    $st = $pdo->prepare("UPDATE pools SET status = ?, matured_at = ?, held_amount = 0 WHERE id = ? AND status = ?");
    $st->execute([$newStatus, time(), (int)$pool['id'], (string)$pool['status']]);

    return $st->rowCount() === 1 ? '' : 'the pool changed - try again';
}

function mature_pool(int $poolId, bool $force = false): string
{
    $pdo = db();

    try {
        $pdo->beginTransaction();

        $st = $pdo->prepare("SELECT * FROM pools WHERE id = ? AND status = 'active' LIMIT 1");
        $st->execute([$poolId]);
        $pool = $st->fetch(PDO::FETCH_ASSOC);

        if (!$pool) {
            $pdo->rollBack();
            return 'it must be active';
        }

        if (!$force && (int)$pool['matures_at'] > time()) {
            $pdo->rollBack();
            return 'it is not due yet (tick force to mature it early)';
        }

        $raised = (int)$pool['raised_amount'];

        if ($raised <= 0) {
            $pdo->rollBack();
            return 'nothing was raised';
        }

        $totalPayout = (int)round($raised * (1 + ((float)$pool['interest_pct'] / 100)));
        $err = pool_payout($pdo, $pool, $totalPayout, 'matured');

        if ($err !== '') {
            $pdo->rollBack();
            return $err;
        }

        $pdo->commit();
        return '';
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        return 'database error';
    }
}

function fail_pool(int $poolId): bool
{
    $st = db()->prepare("
        UPDATE pools
        SET status = 'failed'
        WHERE id = ?
          AND status = 'active'
    ");
    $st->execute([$poolId]);

    return $st->rowCount() === 1;
}

/* Principal back to investors. Before activation the pool still holds it; after activation it comes back
   from the creator. $partial: if the creator can't cover all of it, pay out pro rata what they have. */
function refund_pool(int $poolId, bool $partial = false): string
{
    $pdo = db();

    try {
        $pdo->beginTransaction();

        $st = $pdo->prepare("
            SELECT *
            FROM pools
            WHERE id = ?
              AND status IN ('open', 'active', 'failed')
              AND raised_amount > 0
            LIMIT 1
        ");
        $st->execute([$poolId]);
        $pool = $st->fetch(PDO::FETCH_ASSOC);

        if (!$pool) {
            $pdo->rollBack();
            return 'it has nothing to refund';
        }

        $toPay = (int)$pool['raised_amount'];

        if ($partial) {
            $creator = fetch_user((int)$pool['creator_id']);
            $toPay = min($toPay, max(0, (int)$pool['held_amount']) + max(0, (int)($creator['credits'] ?? 0)));
        }

        $err = pool_payout($pdo, $pool, $toPay, 'refunded');

        if ($err !== '') {
            $pdo->rollBack();
            return $err;
        }

        $pdo->commit();
        return $toPay < (int)$pool['raised_amount'] ? 'partial:' . $toPay : '';
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        return 'database error';
    }
}

/*
|--------------------------------------------------------------------------
| POST handlers
|--------------------------------------------------------------------------
*/

function handle_post(): void
{
    $action = (string)($_POST['action'] ?? '');

    switch ($action) {
        case 'register':
            $username = trim((string)($_POST['username'] ?? ''));
            $password = (string)($_POST['password'] ?? '');
            $passwordConfirm = (string)($_POST['password_confirm'] ?? '');

            if (!preg_match('/^[A-Za-z0-9_]{3,30}$/', $username)) {
                flash('Username must be 3-30 characters and may contain letters, numbers, underscores.');
                redirect(url(['page' => 'register']));
            }

            if (strlen($password) < 8) {
                flash('Password must be at least 8 characters.');
                redirect(url(['page' => 'register']));
            }

            if ($password !== $passwordConfirm) {
                flash('Passwords do not match.');
                redirect(url(['page' => 'register']));
            }

            if (fetch_user_by_name($username)) {
                flash('Username is already taken.');
                redirect(url(['page' => 'register']));
            }

            $userCount = (int)db()->query('SELECT COUNT(*) FROM users')->fetchColumn();
            $isAdmin = ($userCount === 0);
            $credits = $isAdmin ? ADMIN_STARTING_CREDITS : max(0, (int)(get_settings()['starting_credits'] ?? STARTING_CREDITS));

            $st = db()->prepare('
                INSERT INTO users
                    (username, pass_hash, is_admin, credits, created_at)
                VALUES (?, ?, ?, ?, ?)
            ');
            $st->execute([
                $username,
                password_hash($password, PASSWORD_DEFAULT),
                $isAdmin ? 1 : 0,
                $credits,
                time(),
            ]);

            session_regenerate_id(true);
            $_SESSION['user_id'] = (int)db()->lastInsertId();

            flash($isAdmin ? 'Account created. You are the first user and have admin access.' : 'Account created.');
            redirect(url(['page' => 'dashboard']));

        case 'login':
            $username = trim((string)($_POST['username'] ?? ''));
            $password = (string)($_POST['password'] ?? '');

            $user = fetch_user_by_name($username);

            if ($user && password_verify($password, $user['pass_hash'])) {
                session_regenerate_id(true);
                $_SESSION['user_id'] = (int)$user['id'];

                flash('Welcome back, ' . $user['username'] . '.');
                redirect(url(['page' => 'dashboard']));
            }

            flash('Invalid username or password.');
            redirect(url(['page' => 'login']));

        case 'logout':
            $_SESSION = [];
            session_destroy();
            redirect(url(['page' => 'login']));

        case 'create_loan':
            $user = require_user();

            $amount = (int)($_POST['amount'] ?? 0);
            $interestPct = (float)($_POST['interest_pct'] ?? 0);
            $dueDays = (int)($_POST['due_days'] ?? 14);
            $description = trim((string)($_POST['description'] ?? ''));
            $collateralRaw = trim((string)($_POST['collateral'] ?? ''));

            if ($amount <= 0 || $amount > 1000000000) {
                flash('Loan amount must be between 1 and 1,000,000,000 credits.');
                redirect(url(['page' => 'dashboard']));
            }

            if ($interestPct < 0 || $interestPct > 100) {
                flash('Interest must be between 0% and 100%.');
                redirect(url(['page' => 'dashboard']));
            }

            if ($dueDays < 1 || $dueDays > 365) {
                flash('Due days must be between 1 and 365.');
                redirect(url(['page' => 'dashboard']));
            }

            if ($description === '') {
                flash('Loan description is required.');
                redirect(url(['page' => 'dashboard']));
            }

            $collateralItems = [];
            foreach (explode(',', $collateralRaw) as $item) {
                $item = trim($item);
                if ($item !== '') {
                    $collateralItems[] = $item;
                }
            }

            if (!$collateralItems) {
                flash('Add at least one collateral item that may ship instead of credits.');
                redirect(url(['page' => 'dashboard']));
            }

            $collateral = implode(', ', $collateralItems);
            $dueAt = time() + ($dueDays * 86400);

            $st = db()->prepare('
                INSERT INTO loans
                    (borrower_id, lender_id, amount, interest_pct, due_at, description, collateral, status, created_at)
                VALUES (?, NULL, ?, ?, ?, ?, ?, \'open\', ?)
            ');
            $st->execute([
                (int)$user['id'],
                $amount,
                $interestPct,
                $dueAt,
                $description,
                $collateral,
                time(),
            ]);

            $loanId = (int)db()->lastInsertId();
            $autoFunded = maybe_auto_fund($loanId);

            if ($autoFunded) {
                flash('Loan created and automatically funded by admin auto-lend.');
            } else {
                flash('Loan request created.');
            }

            redirect(url(['page' => 'loan', 'id' => $loanId]));

        case 'fund_loan':
            $user = require_user();
            $loanId = (int)($_POST['loan_id'] ?? 0);
            $loan = fetch_loan($loanId);

            if (!$loan) {
                flash('Loan not found.');
                redirect(url(['page' => 'dashboard']));
            }

            if ($loan['status'] !== 'open') {
                flash('Loan is not open.');
                redirect(url(['page' => 'loan', 'id' => $loanId]));
            }

            if ((int)$loan['borrower_id'] === (int)$user['id']) {
                flash('You cannot fund your own loan.');
                redirect(url(['page' => 'loan', 'id' => $loanId]));
            }

            if ((int)$user['credits'] < (int)$loan['amount']) {
                flash('You do not have enough credits to fund this loan.');
                redirect(url(['page' => 'loan', 'id' => $loanId]));
            }

            if (fund_loan($loanId, (int)$user['id'])) {
                flash('Loan funded.');
            } else {
                flash('Could not fund loan. It may already be funded or you lack credits.');
            }

            redirect(url(['page' => 'loan', 'id' => $loanId]));

        case 'repay_loan':
            $user = require_user();
            $loanId = (int)($_POST['loan_id'] ?? 0);

            if (repay_loan($loanId, (int)$user['id'])) {
                flash('Loan repaid. You can now rate the other party.');
            } else {
                flash('Could not repay loan. Check credits and loan status.');
            }

            redirect(url(['page' => 'loan', 'id' => $loanId]));

        case 'default_loan':
            $user = require_user();
            $loanId = (int)($_POST['loan_id'] ?? 0);

            if (default_loan($loanId, (int)$user['id'], (bool)$user['is_admin'])) {
                flash('Loan marked defaulted. Collateral may now ship to lender.');
            } else {
                flash('Could not default loan. It must be active and due unless admin override.');
            }

            redirect(url(['page' => 'loan', 'id' => $loanId]));

        case 'cancel_loan':
            $user = require_user();
            $loanId = (int)($_POST['loan_id'] ?? 0);

            if (cancel_loan($loanId, (int)$user['id'])) {
                flash('Loan request cancelled.');
            } else {
                flash('Could not cancel loan.');
            }

            redirect(url(['page' => 'loan', 'id' => $loanId]));

        case 'rate':
            $user = require_user();
            $loanId = (int)($_POST['loan_id'] ?? 0);
            $loan = fetch_loan($loanId);

            if (!$loan || !in_array($loan['status'], ['repaid', 'defaulted'], true) || empty($loan['lender_id'])) {
                flash('This loan cannot be rated.');
                redirect(url(['page' => 'dashboard']));
            }

            $ratedId = 0;

            if ((int)$user['id'] === (int)$loan['borrower_id']) {
                $ratedId = (int)$loan['lender_id'];
            } elseif ((int)$user['id'] === (int)$loan['lender_id']) {
                $ratedId = (int)$loan['borrower_id'];
            } else {
                flash('Only loan participants can rate.');
                redirect(url(['page' => 'loan', 'id' => $loanId]));
            }

            $stars = (int)($_POST['stars'] ?? 0);

            if ($stars < 1 || $stars > 5) {
                flash('Stars must be 1-5.');
                redirect(url(['page' => 'loan', 'id' => $loanId]));
            }

            $comment = (get_settings()['rating_comments'] ?? '1') === '1' ? trim((string)($_POST['comment'] ?? '')) : '';
            if (function_exists('mb_substr')) {
                $comment = mb_substr($comment, 0, 500);
            } else {
                $comment = substr($comment, 0, 500);
            }

            $res = add_rating($loanId, (int)$user['id'], $ratedId, $stars, $comment);
            if ($res === '') {
                flash('Rating saved. Rating weight is based on your feedback rating.');
            } elseif ($res === 'dup') {
                flash('You already rated this user for this loan.');
            } else {
                flash('Rating saved with your comment, but it does not count toward their score: ' . substr($res, 6) . '.');
            }

            redirect(url(['page' => 'loan', 'id' => $loanId]));

        case 'admin_save_auto':
            $admin = require_admin();

            $enabled = isset($_POST['auto_enabled']) ? '1' : '0';
            $minRating = min(5.0, max(0.0, (float)($_POST['auto_min_rating'] ?? 5.0)));
            $minCount = max(0, (int)($_POST['auto_min_count'] ?? 0));
            $maxAmount = max(0, (int)($_POST['auto_max_amount'] ?? 0));
            $maxInterest = min(100.0, max(0.0, (float)($_POST['auto_max_interest'] ?? 0)));
            $autoAdminId = (int)($_POST['auto_admin_id'] ?? $admin['id']);

            $autoAdmin = fetch_user($autoAdminId);

            if (!$autoAdmin || !$autoAdmin['is_admin']) {
                $autoAdminId = (int)$admin['id'];
            }

            set_setting('auto_enabled', $enabled);
            set_setting('auto_min_rating', (string)$minRating);
            set_setting('auto_min_count', (string)$minCount);
            set_setting('auto_max_amount', (string)$maxAmount);
            set_setting('auto_max_interest', (string)$maxInterest);
            set_setting('auto_admin_id', (string)$autoAdminId);

            flash('Automatic lending settings saved.');
            redirect(url(['page' => 'admin']));

        case 'admin_save_trust':
            require_admin();
            set_setting('pools_enabled', isset($_POST['pools_enabled']) ? '1' : '0');
            set_setting('rate_min_loan', (string)max(0, (int)($_POST['rate_min_loan'] ?? 0)));
            set_setting('rate_min_credits', (string)max(0, (int)($_POST['rate_min_credits'] ?? 0)));
            set_setting('rate_min_age_days', (string)max(0, min(3650, (int)($_POST['rate_min_age_days'] ?? 0))));
            set_setting('rate_prior_weight', (string)max(0.0, min(100.0, (float)($_POST['rate_prior_weight'] ?? 1))));
            set_setting('auto_min_weight', (string)max(0.0, (float)($_POST['auto_min_weight'] ?? 0)));
            set_setting('starting_credits', (string)max(0, (int)($_POST['starting_credits'] ?? 0)));
            set_setting('rating_comments', isset($_POST['rating_comments']) ? '1' : '0');
            flash('Pool and rating settings saved.');
            redirect(url(['page' => 'admin']));

        case 'admin_grant_credits':
            $admin = require_admin();
            $targetId = (int)($_POST['user_id'] ?? 0);
            $amount = (int)($_POST['amount'] ?? 0);

            $target = fetch_user($targetId);

            if (!$target) {
                flash('User not found.');
                redirect(url(['page' => 'admin']));
            }

            if ($amount <= 0 || $amount > 1000000000) {
                flash('Grant amount must be between 1 and 1,000,000,000 credits.');
                redirect(url(['page' => 'admin']));
            }

            add_credits($targetId, $amount);

            flash('Granted ' . number_format($amount) . ' credits to ' . $target['username'] . '.');
            redirect(url(['page' => 'admin']));

        case 'admin_toggle_admin':
            $admin = require_admin();
            $targetId = (int)($_POST['user_id'] ?? 0);
            $newAdmin = (int)($_POST['new_admin'] ?? 0);

            $target = fetch_user($targetId);

            if (!$target) {
                flash('User not found.');
                redirect(url(['page' => 'admin']));
            }

            if ((int)$target['id'] === (int)$admin['id']) {
                flash('You cannot change your own admin status.');
                redirect(url(['page' => 'admin']));
            }

            $st = db()->prepare('UPDATE users SET is_admin = ? WHERE id = ?');
            $st->execute([$newAdmin ? 1 : 0, $targetId]);

            flash('Updated admin status for ' . $target['username'] . '.');
            redirect(url(['page' => 'admin']));

        case 'admin_run_auto':
            require_admin();

            $count = run_auto_lend();

            flash('Auto-lend scan complete. Funded ' . $count . ' open loan(s).');
            redirect(url(['page' => 'admin']));

        case 'create_pool':
            $admin = require_admin();

            if (!pools_enabled()) {
                flash('Pools are switched off (Admin page).');
                redirect(url(['page' => 'admin']));
            }

            $title = trim((string)($_POST['title'] ?? ''));
            $type = (string)($_POST['type'] ?? '');
            $description = trim((string)($_POST['description'] ?? ''));
            $targetAmount = (int)($_POST['target_amount'] ?? 0);
            $interestPct = (float)($_POST['interest_pct'] ?? 0);
            $termDays = (int)($_POST['term_days'] ?? 0);

            if (!in_array($type, ['drop_shipping', 'bond'], true)) {
                flash('Invalid pool type.');
                redirect(url(['page' => 'pools']));
            }

            if ($title === '') {
                flash('Pool title is required.');
                redirect(url(['page' => 'pools']));
            }

            if ($description === '') {
                flash('Pool description is required.');
                redirect(url(['page' => 'pools']));
            }

            if ($targetAmount <= 0 || $targetAmount > 1000000000) {
                flash('Pool target must be between 1 and 1,000,000,000 credits.');
                redirect(url(['page' => 'pools']));
            }

            if ($interestPct < 0 || $interestPct > 100) {
                flash('Pool interest must be between 0% and 100%.');
                redirect(url(['page' => 'pools']));
            }

            if ($termDays < 1 || $termDays > 3650) {
                flash('Pool term must be between 1 and 3650 days.');
                redirect(url(['page' => 'pools']));
            }

            $st = db()->prepare('
                INSERT INTO pools
                    (creator_id, title, type, description, target_amount, raised_amount, interest_pct, term_days, status, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?, ?, \'open\', ?)
            ');
            $st->execute([
                (int)$admin['id'],
                $title,
                $type,
                $description,
                $targetAmount,
                $interestPct,
                $termDays,
                time(),
            ]);

            $poolId = (int)db()->lastInsertId();

            flash('Pool created.');
            redirect(url(['page' => 'pool', 'id' => $poolId]));

        case 'invest_pool':
            $user = require_user();
            $poolId = (int)($_POST['pool_id'] ?? 0);

            if (!pools_enabled()) {
                flash('Pools are switched off right now.');
                redirect(url(['page' => 'dashboard']));
            }
            $amount = (int)($_POST['amount'] ?? 0);

            if ($amount <= 0 || $amount > 1000000000) {
                flash('Investment amount must be between 1 and 1,000,000,000 credits.');
                redirect(url(['page' => 'pool', 'id' => $poolId]));
            }

            if (invest_pool($poolId, (int)$user['id'], $amount)) {
                flash('Investment confirmed.');
            } else {
                flash('Could not invest. Check pool status, remaining target, and your credits.');
            }

            redirect(url(['page' => 'pool', 'id' => $poolId]));

        case 'admin_mature_pool':
            require_admin();
            $poolId = (int)($_POST['pool_id'] ?? 0);
            $force = isset($_POST['force']);

            $err = mature_pool($poolId, $force);
            flash($err === '' ? 'Pool matured and investors were paid (from the pool creator\'s balance).' : 'Could not mature pool: ' . $err . '.');

            redirect(url(['page' => 'pool', 'id' => $poolId]));

        case 'admin_fail_pool':
            require_admin();
            $poolId = (int)($_POST['pool_id'] ?? 0);

            if (fail_pool($poolId)) {
                flash('Pool marked failed.');
            } else {
                flash('Could not fail pool. It must be active.');
            }

            redirect(url(['page' => 'pool', 'id' => $poolId]));

        case 'admin_refund_pool':
            require_admin();
            $poolId = (int)($_POST['pool_id'] ?? 0);

            $err = refund_pool($poolId, isset($_POST['partial']));
            if ($err === '') {
                flash('Pool refunded principal to investors.');
            } elseif (str_starts_with($err, 'partial:')) {
                flash('Partial refund: ' . number_format((int)substr($err, 8)) . ' credits paid out pro rata (all the creator had).');
            } else {
                flash('Could not refund pool: ' . $err . '. To pay out what the creator has, tick "partial refund".');
            }

            redirect(url(['page' => 'pool', 'id' => $poolId]));

        default:
            $user = current_user();
            flash('Unknown action.');
            redirect(url(['page' => $user ? 'dashboard' : 'login']));
    }
}

/*
|--------------------------------------------------------------------------
| Rendering helpers
|--------------------------------------------------------------------------
*/

function render_header(?array $user, string $title = 'Loan Depot'): void
{
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= e($title) ?> - Loan Depot</title>
    <style>
        :root {
            color-scheme: dark;
        }
        body {
            margin: 0;
            font-family: system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif;
            background: #0b1220;
            color: #e5eef7;
        }
        a {
            color: #7dd3fc;
            text-decoration: none;
        }
        a:hover {
            text-decoration: underline;
        }
        .topbar {
            background: #101a2d;
            border-bottom: 1px solid #24334d;
            padding: 12px 20px;
            display: flex;
            gap: 14px;
            align-items: center;
            flex-wrap: wrap;
        }
        .brand {
            font-weight: 700;
            font-size: 18px;
        }
        .container {
            max-width: 1150px;
            margin: 0 auto;
            padding: 20px;
        }
        .card {
            background: #101a2d;
            border: 1px solid #24334d;
            border-radius: 12px;
            padding: 16px;
            margin-bottom: 18px;
        }
        h1, h2, h3 {
            margin-top: 0;
        }
        label {
            display: block;
            margin: 10px 0 4px;
            font-weight: 600;
        }
        input[type=text],
        input[type=password],
        input[type=number],
        textarea,
        select {
            width: 100%;
            max-width: 480px;
            padding: 10px;
            border-radius: 8px;
            border: 1px solid #2c405f;
            background: #0b1220;
            color: #e5eef7;
            box-sizing: border-box;
        }
        textarea {
            min-height: 90px;
            resize: vertical;
        }
        .btn {
            display: inline-block;
            border: 0;
            border-radius: 8px;
            padding: 10px 14px;
            background: #2563eb;
            color: white;
            cursor: pointer;
            font-weight: 600;
        }
        .btn:hover {
            background: #1d4ed8;
        }
        .btn.danger {
            background: #b91c1c;
        }
        .btn.danger:hover {
            background: #991b1b;
        }
        .btn.small {
            padding: 6px 10px;
            font-size: 13px;
        }
        .btn:disabled {
            opacity: 0.5;
            cursor: not-allowed;
        }
        .inline {
            display: inline;
        }
        table {
            width: 100%;
            border-collapse: collapse;
        }
        th, td {
            padding: 10px 8px;
            border-bottom: 1px solid #24334d;
            text-align: left;
            vertical-align: middle;
        }
        th {
            color: #9fb3d1;
            font-size: 13px;
            text-transform: uppercase;
            letter-spacing: 0.04em;
        }
        .badge {
            display: inline-block;
            padding: 4px 8px;
            border-radius: 999px;
            font-size: 12px;
            font-weight: 700;
        }
        .badge.open { background: #1d4ed8; }
        .badge.active { background: #0f766e; }
        .badge.repaid { background: #15803d; }
        .badge.defaulted { background: #b91c1c; }
        .badge.cancelled { background: #52525b; }
        .flash {
            background: #12325a;
            border: 1px solid #2563eb;
            color: #dbeafe;
            padding: 10px 12px;
            border-radius: 8px;
            margin-bottom: 12px;
        }
        .muted {
            color: #9fb3d1;
        }
        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
            gap: 16px;
        }
        .stat {
            font-size: 24px;
            font-weight: 800;
        }
        .actions {
            display: flex;
            gap: 6px;
            flex-wrap: wrap;
        }
        .right {
            margin-left: auto;
        }
    </style>
</head>
<body>
    <div class="topbar">
        <span class="brand">🏦 Loan Depot</span>

        <?php if ($user): ?>
            <a href="<?= e(url(['page' => 'dashboard'])) ?>">Dashboard</a>
            <?php if (pools_enabled() || !empty($user['is_admin']) || user_has_pool_stake((int)$user['id'])): ?><a href="<?= e(url(['page' => 'pools'])) ?>">Pools</a><?php endif; ?>

            <?php if ($user['is_admin']): ?>
                <a href="<?= e(url(['page' => 'admin'])) ?>">Admin</a>
            <?php endif; ?>

            <span class="right muted">
                <?= e($user['username']) ?> |
                Credits: <?= e(number_format((float)$user['credits'])) ?> |
                <?= e(rating_label($user)) ?>
            </span>

            <form method="post" class="inline">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="logout">
                <button class="btn small danger">Logout</button>
            </form>
        <?php endif; ?>
    </div>

    <main class="container">
        <?php foreach (flash() as $message): ?>
            <div class="flash"><?= e($message) ?></div>
        <?php endforeach; ?>
<?php
}

function render_footer(): void
{
?>
    </main>
</body>
</html>
<?php
}

/*
|--------------------------------------------------------------------------
| Pages
|--------------------------------------------------------------------------
*/

function render_login(): void
{
    render_header(null, 'Login');
?>
    <div class="card" style="max-width: 520px; margin: 40px auto;">
        <h1>Login</h1>
        <form method="post">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="login">

            <label for="username">Username</label>
            <input type="text" id="username" name="username" required>

            <label for="password">Password</label>
            <input type="password" id="password" name="password" required>

            <p>
                <button class="btn">Login</button>
            </p>
        </form>

        <p class="muted">
            No account? <a href="<?= e(url(['page' => 'register'])) ?>">Register</a>.
        </p>
    </div>
<?php
    render_footer();
}

function render_register(): void
{
    render_header(null, 'Register');
?>
    <div class="card" style="max-width: 520px; margin: 40px auto;">
        <h1>Register</h1>
        <p class="muted">The first registered account becomes admin.</p>

        <form method="post">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="register">

            <label for="username">Username</label>
            <input type="text" id="username" name="username" required>

            <label for="password">Password</label>
            <input type="password" id="password" name="password" required>

            <label for="password_confirm">Confirm password</label>
            <input type="password" id="password_confirm" name="password_confirm" required>

            <p>
                <button class="btn">Create account</button>
            </p>
        </form>

        <p class="muted">
            Already have an account? <a href="<?= e(url(['page' => 'login'])) ?>">Login</a>.
        </p>
    </div>
<?php
    render_footer();
}

function render_dashboard(array $user): void
{
    $loans = all_loans();
    $settings = get_settings();

    render_header($user, 'Dashboard');
?>
    <div class="grid">
        <div class="card">
            <h2>Your Account</h2>
            <div class="stat"><?= e(number_format((float)$user['credits'])) ?> credits</div>
            <p>
                Weighted rating: <?= e(rating_label($user)) ?><br>
                Admin: <?= $user['is_admin'] ? 'Yes' : 'No' ?>
            </p>
            <p class="muted">
                Ratings are weighted. Feedback from users with high ratings has more influence.
            </p>
        </div>

        <div class="card">
            <h2>Create Loan Request</h2>

            <?php if (($settings['auto_enabled'] ?? '0') === '1'): ?>
                <p class="muted">
                    Automatic admin lending is active. If your rating is high enough, your loan may be funded instantly.
                </p>
            <?php endif; ?>

            <form method="post">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="create_loan">

                <label for="amount">Amount in credits</label>
                <input type="number" id="amount" name="amount" min="1" step="1" required>

                <label for="interest_pct">Interest %</label>
                <input type="number" id="interest_pct" name="interest_pct" min="0" max="100" step="0.01" value="5" required>

                <label for="due_days">Due in days</label>
                <input type="number" id="due_days" name="due_days" min="1" max="365" value="14" required>

                <label for="description">Loan description</label>
                <textarea id="description" name="description" required placeholder="Why do you need credits? How will you repay?"></textarea>

                <label for="collateral">Collateral / items that may ship instead of credits</label>
                <input type="text" id="collateral" name="collateral" required placeholder="GPU, car title, collectible, laptop">

                <p>
                    <button class="btn">Create loan request</button>
                </p>
            </form>
        </div>
    </div>

    <div class="card">
        <h2>Loans</h2>

        <?php if (!$loans): ?>
            <p class="muted">No loans yet. Create the first loan request.</p>
        <?php else: ?>
            <div style="overflow-x:auto;">
                <table>
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Borrower</th>
                            <th>Amount</th>
                            <th>Interest</th>
                            <th>Total Due</th>
                            <th>Due</th>
                            <th>Status</th>
                            <th>Lender</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($loans as $loan): ?>
                            <?php
                            $loanId = (int)$loan['id'];
                            $dueAt = (int)$loan['due_at'];
                            $total = total_due($loan);
                            ?>
                            <tr>
                                <td>#<?= $loanId ?></td>
                                <td><?= e($loan['borrower_name']) ?></td>
                                <td><?= e(number_format((float)$loan['amount'])) ?></td>
                                <td><?= e(number_format((float)$loan['interest_pct'], 2)) ?>%</td>
                                <td><?= e(number_format((float)$total)) ?></td>
                                <td><?= e(date('Y-m-d H:i', $dueAt)) ?></td>
                                <td><?= status_badge($loan['status']) ?></td>
                                <td><?= e($loan['lender_name'] ?? '—') ?></td>
                                <td>
                                    <div class="actions">
                                        <a class="btn small" href="<?= e(url(['page' => 'loan', 'id' => $loanId])) ?>">View</a>

                                        <?php if ($loan['status'] === 'open' && (int)$loan['borrower_id'] !== (int)$user['id']): ?>
                                            <form method="post" class="inline"
                                                  onsubmit="return confirm('Fund loan #<?= $loanId ?> with <?= (int)$loan['amount'] ?> credits?');">
                                                <?= csrf_field() ?>
                                                <input type="hidden" name="action" value="fund_loan">
                                                <input type="hidden" name="loan_id" value="<?= $loanId ?>">
                                                <button class="btn small" <?= ((int)$user['credits'] < (int)$loan['amount']) ? 'disabled' : '' ?>>
                                                    Confirm Fund
                                                </button>
                                            </form>
                                        <?php endif; ?>

                                        <?php if ($loan['status'] === 'open' && (int)$loan['borrower_id'] === (int)$user['id']): ?>
                                            <form method="post" class="inline" onsubmit="return confirm('Cancel this loan request?');">
                                                <?= csrf_field() ?>
                                                <input type="hidden" name="action" value="cancel_loan">
                                                <input type="hidden" name="loan_id" value="<?= $loanId ?>">
                                                <button class="btn small danger">Cancel</button>
                                            </form>
                                        <?php endif; ?>

                                        <?php if ($loan['status'] === 'active' && (int)$loan['borrower_id'] === (int)$user['id']): ?>
                                            <form method="post" class="inline" onsubmit="return confirm('Repay this loan?');">
                                                <?= csrf_field() ?>
                                                <input type="hidden" name="action" value="repay_loan">
                                                <input type="hidden" name="loan_id" value="<?= $loanId ?>">
                                                <button class="btn small" <?= ((int)$user['credits'] < $total) ? 'disabled' : '' ?>>
                                                    Repay <?= e(number_format((float)$total)) ?>
                                                </button>
                                            </form>
                                        <?php endif; ?>

                                        <?php
                                        $canDefault = false;
                                        if ($loan['status'] === 'active') {
                                            $isLender = ((int)$loan['lender_id'] === (int)$user['id']);
                                            $isAdmin = (bool)$user['is_admin'];

                                            if (($isLender || $isAdmin) && ($dueAt <= time() || $isAdmin)) {
                                                $canDefault = true;
                                            }
                                        }
                                        ?>

                                        <?php if ($canDefault): ?>
                                            <form method="post" class="inline" onsubmit="return confirm('Mark defaulted and allow collateral to ship?');">
                                                <?= csrf_field() ?>
                                                <input type="hidden" name="action" value="default_loan">
                                                <input type="hidden" name="loan_id" value="<?= $loanId ?>">
                                                <button class="btn small danger">Default / Ship Collateral</button>
                                            </form>
                                        <?php endif; ?>
                                    </div>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </div>
<?php
    render_footer();
}

function render_loan(array $user, array $loan): void
{
    $loanId = (int)$loan['id'];
    $dueAt = (int)$loan['due_at'];
    $total = total_due($loan);
    $ratings = fetch_loan_ratings($loanId);

    $collateralItems = [];
    foreach (explode(',', (string)$loan['collateral']) as $item) {
        $item = trim($item);
        if ($item !== '') {
            $collateralItems[] = $item;
        }
    }

    $ratedId = 0;
    $ratedName = '';

    if (in_array($loan['status'], ['repaid', 'defaulted'], true) && !empty($loan['lender_id'])) {
        if ((int)$user['id'] === (int)$loan['borrower_id']) {
            $ratedId = (int)$loan['lender_id'];
            $ratedName = (string)($loan['lender_name'] ?? 'Lender');
        } elseif ((int)$user['id'] === (int)$loan['lender_id']) {
            $ratedId = (int)$loan['borrower_id'];
            $ratedName = (string)$loan['borrower_name'];
        }
    }

    render_header($user, 'Loan #' . $loanId);
?>
    <div class="card">
        <h1>Loan #<?= $loanId ?></h1>

        <p><?= status_badge($loan['status']) ?></p>

        <p>
            <strong>Borrower:</strong> <?= e($loan['borrower_name']) ?><br>
            <strong>Lender:</strong> <?= e($loan['lender_name'] ?? 'Unfunded') ?><br>
            <strong>Amount:</strong> <?= e(number_format((float)$loan['amount'])) ?> credits<br>
            <strong>Interest:</strong> <?= e(number_format((float)$loan['interest_pct'], 2)) ?>%<br>
            <strong>Total due:</strong> <?= e(number_format((float)$total)) ?> credits<br>
            <strong>Due:</strong> <?= e(date('Y-m-d H:i', $dueAt)) ?>
            <?php if ($dueAt < time() && $loan['status'] === 'active'): ?>
                <span class="badge defaulted">Overdue</span>
            <?php endif; ?>
        </p>

        <p>
            <strong>Description</strong><br>
            <?= nl2br(e($loan['description'])) ?>
        </p>

        <p><strong>Collateral / items that may ship instead of credits</strong></p>

        <?php if ($collateralItems): ?>
            <ul>
                <?php foreach ($collateralItems as $item): ?>
                    <li><?= e($item) ?></li>
                <?php endforeach; ?>
            </ul>
        <?php else: ?>
            <p class="muted">No collateral listed.</p>
        <?php endif; ?>

        <?php if ($loan['status'] === 'defaulted'): ?>
            <p class="flash">
                This loan defaulted. Collateral may be shipped to the lender instead of credit repayment.
            </p>
        <?php endif; ?>
    </div>

    <div class="card">
        <h2>Actions</h2>

        <div class="actions">
            <?php if ($loan['status'] === 'open' && (int)$loan['borrower_id'] !== (int)$user['id']): ?>
                <form method="post" class="inline"
                      onsubmit="return confirm('Fund loan #<?= $loanId ?> with <?= (int)$loan['amount'] ?> credits?');">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="fund_loan">
                    <input type="hidden" name="loan_id" value="<?= $loanId ?>">
                    <button class="btn" <?= ((int)$user['credits'] < (int)$loan['amount']) ? 'disabled' : '' ?>>
                        Confirm Fund <?= e(number_format((float)$loan['amount'])) ?> credits
                    </button>
                </form>
            <?php endif; ?>

            <?php if ($loan['status'] === 'open' && (int)$loan['borrower_id'] === (int)$user['id']): ?>
                <form method="post" class="inline" onsubmit="return confirm('Cancel this loan request?');">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="cancel_loan">
                    <input type="hidden" name="loan_id" value="<?= $loanId ?>">
                    <button class="btn danger">Cancel Loan Request</button>
                </form>
            <?php endif; ?>

            <?php if ($loan['status'] === 'active' && (int)$loan['borrower_id'] === (int)$user['id']): ?>
                <form method="post" class="inline" onsubmit="return confirm('Repay this loan?');">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="repay_loan">
                    <input type="hidden" name="loan_id" value="<?= $loanId ?>">
                    <button class="btn" <?= ((int)$user['credits'] < $total) ? 'disabled' : '' ?>>
                        Repay <?= e(number_format((float)$total)) ?> credits
                    </button>
                </form>
            <?php endif; ?>

            <?php
            $canDefault = false;
            if ($loan['status'] === 'active') {
                $isLender = ((int)$loan['lender_id'] === (int)$user['id']);
                $isAdmin = (bool)$user['is_admin'];

                if (($isLender || $isAdmin) && ($dueAt <= time() || $isAdmin)) {
                    $canDefault = true;
                }
            }
            ?>

            <?php if ($canDefault): ?>
                <form method="post" class="inline" onsubmit="return confirm('Mark defaulted and allow collateral to ship?');">
                    <?= csrf_field() ?>
                    <input type="hidden" name="action" value="default_loan">
                    <input type="hidden" name="loan_id" value="<?= $loanId ?>">
                    <button class="btn danger">Default / Ship Collateral</button>
                </form>
            <?php endif; ?>
        </div>
    </div>

    <?php if ($ratedId && !hasRated($loanId, (int)$user['id'], $ratedId)): ?>
        <div class="card">
            <h2>Rate <?= e($ratedName) ?></h2>

            <p class="muted">
                Your rating weight is based on your own feedback rating.
            </p>

            <form method="post">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="rate">
                <input type="hidden" name="loan_id" value="<?= $loanId ?>">

                <label for="stars">Stars</label>
                <select id="stars" name="stars" required>
                    <option value="5">5 - Excellent</option>
                    <option value="4">4 - Good</option>
                    <option value="3">3 - Okay</option>
                    <option value="2">2 - Poor</option>
                    <option value="1">1 - Bad</option>
                </select>

                <?php if ((get_settings()['rating_comments'] ?? '1') === '1'): ?>
                <label for="comment">Comment</label>
                <textarea id="comment" name="comment" maxlength="500" placeholder="Optional feedback"></textarea>
                <?php endif; ?>

                <p>
                    <button class="btn">Save Rating</button>
                </p>
            </form>
        </div>
    <?php endif; ?>

    <div class="card">
        <h2>Ratings for this loan</h2>

        <?php if (!$ratings): ?>
            <p class="muted">No ratings yet. Ratings appear after the loan is repaid or defaulted.</p>
        <?php else: ?>
            <table>
                <thead>
                    <tr>
                        <th>Rater</th>
                        <th>Rated</th>
                        <th>Stars</th>
                        <th>Weight</th>
                        <?php if ((get_settings()['rating_comments'] ?? '1') === '1'): ?><th>Comment</th><?php endif; ?>
                        <th>Date</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($ratings as $rating): ?>
                        <tr>
                            <td><?= e($rating['rater_name']) ?></td>
                            <td><?= e($rating['rated_name']) ?></td>
                            <td><?= e(str_repeat('★', (int)$rating['stars'])) ?><?= e(str_repeat('☆', 5 - (int)$rating['stars'])) ?></td>
                            <td><?= e(number_format((float)$rating['weight'], 2)) ?><?php if (isset($rating['counted']) && !(int)$rating['counted']): ?><br><small class="muted" title="<?= e($rating['note'] ?? '') ?>">not counted</small><?php endif; ?></td>
                            <?php if ((get_settings()['rating_comments'] ?? '1') === '1'): ?><td><?= e($rating['comment']) ?></td><?php endif; ?>
                            <td><?= e(date('Y-m-d H:i', (int)$rating['created_at'])) ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        <?php endif; ?>
    </div>
<?php
    render_footer();
}

function render_pools(array $user): void
{
    $pools = all_pools();

    if (!pools_enabled() && !$user['is_admin']) {
        $pools = array_values(array_filter($pools, fn($p) => user_has_pool_stake((int)$user['id'], (int)$p['id'])));
    }

    render_header($user, 'Pools');
?>
    <?php if (!pools_enabled()): ?>
        <div class="card"><p class="muted" style="margin:0"><strong>Pools are switched off.</strong>
            <?= $user['is_admin'] ? 'Switch them back on in Admin. Pools that still hold credits are listed here so you can mature or refund them.' : 'Pools you put credits into are still listed here.' ?></p></div>
    <?php endif; ?>
    <?php if ($user['is_admin'] && pools_enabled()): ?>
        <div class="card">
            <h2>Create Money Pool</h2>

            <form method="post">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="create_pool">

                <label for="title">Pool title</label>
                <input type="text" id="title" name="title" required placeholder="Example: Winter Dropshipping Run">

                <label for="type">Pool type</label>
                <select id="type" name="type" required>
                    <option value="drop_shipping">Drop Shipping</option>
                    <option value="bond">High-Interest Bond</option>
                </select>

                <label for="description">Description</label>
                <textarea id="description" name="description" required placeholder="What is this pool funding?"></textarea>

                <label for="target_amount">Target amount</label>
                <input type="number" id="target_amount" name="target_amount" min="1" step="1" required>

                <label for="interest_pct">Interest % at maturity</label>
                <input type="number" id="interest_pct" name="interest_pct" min="0" max="100" step="0.01" value="10" required>

                <label for="term_days">Term in days</label>
                <input type="number" id="term_days" name="term_days" min="1" max="3650" value="30" required>

                <p>
                    <button class="btn">Create Pool</button>
                </p>
            </form>
        </div>
    <?php endif; ?>

    <div class="card">
        <h2>Money Pools</h2>

        <?php if (!$pools): ?>
            <p class="muted">No pools yet.</p>
        <?php else: ?>
            <div style="overflow-x:auto;">
                <table>
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Type</th>
                            <th>Title</th>
                            <th>Target</th>
                            <th>Raised</th>
                            <th>Interest</th>
                            <th>Term</th>
                            <th>Status</th>
                            <th>Investors</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($pools as $pool): ?>
                            <?php $poolId = (int)$pool['id']; ?>
                            <tr>
                                <td>#<?= $poolId ?></td>
                                <td><?= e(pool_type_label((string)$pool['type'])) ?></td>
                                <td><?= e($pool['title']) ?></td>
                                <td><?= e(number_format((float)$pool['target_amount'])) ?></td>
                                <td><?= e(number_format((float)$pool['raised_amount'])) ?></td>
                                <td><?= e(number_format((float)$pool['interest_pct'], 2)) ?>%</td>
                                <td><?= (int)$pool['term_days'] ?>d</td>
                                <td><?= status_badge((string)$pool['status']) ?></td>
                                <td><?= (int)$pool['investor_count'] ?></td>
                                <td>
                                    <a class="btn small" href="<?= e(url(['page' => 'pool', 'id' => $poolId])) ?>">View</a>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </div>
<?php
    render_footer();
}

function render_pool(array $user, array $pool): void
{
    $poolId = (int)$pool['id'];
    $investors = pool_investors($poolId);
    $myTotal = user_pool_total($poolId, (int)$user['id']);
    $remaining = max(0, (int)$pool['target_amount'] - (int)$pool['raised_amount']);

    render_header($user, 'Pool #' . $poolId);
?>
    <div class="card">
        <h1><?= e($pool['title']) ?></h1>

        <p><?= status_badge((string)$pool['status']) ?></p>

        <p>
            <strong>Type:</strong> <?= e(pool_type_label((string)$pool['type'])) ?><br>
            <strong>Creator:</strong> <?= e($pool['creator_name']) ?><br>
            <strong>Target:</strong> <?= e(number_format((float)$pool['target_amount'])) ?> credits<br>
            <strong>Raised:</strong> <?= e(number_format((float)$pool['raised_amount'])) ?> credits<br>
            <strong>Remaining:</strong> <?= e(number_format((float)$remaining)) ?> credits<br>
            <strong>Interest:</strong> <?= e(number_format((float)$pool['interest_pct'], 2)) ?>%<br>
            <strong>Term:</strong> <?= (int)$pool['term_days'] ?> days<br>
            <strong>Your investment:</strong> <?= e(number_format((float)$myTotal)) ?> credits
        </p>

        <?php if (!empty($pool['matures_at'])): ?>
            <p>
                <strong>Matures:</strong> <?= e(date('Y-m-d H:i', (int)$pool['matures_at'])) ?>
            </p>
        <?php endif; ?>

        <p>
            <strong>Description</strong><br>
            <?= nl2br(e($pool['description'])) ?>
        </p>
    </div>

    <?php
        $creatorRow = fetch_user((int)$pool['creator_id']);
        $payoutDue = (int)round((int)$pool['raised_amount'] * (1 + ((float)$pool['interest_pct'] / 100)));
    ?>
    <?php if (in_array($pool['status'], ['open', 'active', 'failed'], true)): ?>
    <div class="card">
        <h2>Where the credits are</h2>
        <p class="muted" style="margin:0">
            Held by the pool: <strong><?= e(number_format((int)$pool['held_amount'])) ?></strong> credits.
            When the pool is full, the raised credits go to its creator (<?= e($creatorRow['username'] ?? '?') ?>), who pays investors back
            from their own balance at maturity: <strong><?= e(number_format($payoutDue)) ?></strong> credits for what's raised so far
            (principal + <?= e((string)(float)$pool['interest_pct']) ?>%). Nothing is paid from other investors' credits.
        </p>
    </div>
    <?php endif; ?>

    <?php if ($pool['status'] === 'open' && $remaining > 0 && pools_enabled()): ?>
        <div class="card">
            <h2>Invest</h2>

            <form method="post" onsubmit="return confirm('Invest this amount into the pool?');">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="invest_pool">
                <input type="hidden" name="pool_id" value="<?= $poolId ?>">

                <label for="amount">Amount</label>
                <input type="number" id="amount" name="amount" min="1" max="<?= (int)$remaining ?>" step="1" required>

                <p>
                    <button class="btn">Confirm Investment</button>
                </p>
            </form>
        </div>
    <?php endif; ?>

    <?php if ($user['is_admin']): ?>
        <div class="card">
            <h2>Admin Pool Actions</h2>

            <div class="actions">
                <?php if ($pool['status'] === 'active'): ?>
                    <p class="muted">Paying out takes <?= e(number_format(max(0, $payoutDue - (int)$pool['held_amount']))) ?> credits from <?= e($creatorRow['username'] ?? '?') ?>'s balance
                        (they have <?= e(number_format((int)($creatorRow['credits'] ?? 0))) ?>).</p>
                    <form method="post" class="inline" onsubmit="return confirm('Mature this pool and pay investors?');">
                        <?= csrf_field() ?>
                        <input type="hidden" name="action" value="admin_mature_pool">
                        <input type="hidden" name="pool_id" value="<?= $poolId ?>">
                        <label style="display:inline-block; margin-right:8px;">
                            <input type="checkbox" name="force" value="1"> Force mature even if not due
                        </label>
                        <button class="btn small">Mature & Pay</button>
                    </form>

                    <form method="post" class="inline" onsubmit="return confirm('Mark this pool failed?');">
                        <?= csrf_field() ?>
                        <input type="hidden" name="action" value="admin_fail_pool">
                        <input type="hidden" name="pool_id" value="<?= $poolId ?>">
                        <button class="btn small danger">Fail Pool</button>
                    </form>
                <?php endif; ?>

                <?php if (in_array($pool['status'], ['open', 'active', 'failed'], true)): ?>
                    <form method="post" class="inline" onsubmit="return confirm('Refund principal to investors?');">
                        <?= csrf_field() ?>
                        <input type="hidden" name="action" value="admin_refund_pool">
                        <input type="hidden" name="pool_id" value="<?= $poolId ?>">
                        <label style="display:inline-block; margin-right:8px;" title="If the creator can't cover the whole principal, pay out pro rata whatever they have">
                            <input type="checkbox" name="partial" value="1"> partial refund if short
                        </label>
                        <button class="btn small danger">Refund Principal</button>
                    </form>
                <?php endif; ?>
            </div>
        </div>
    <?php endif; ?>

    <div class="card">
        <h2>Investors</h2>

        <?php if (!$investors): ?>
            <p class="muted">No investments yet.</p>
        <?php else: ?>
            <table>
                <thead>
                    <tr>
                        <th>User</th>
                        <th>Total Invested</th>
                        <th>Investment Count</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($investors as $investor): ?>
                        <tr>
                            <td><?= e($investor['username']) ?></td>
                            <td><?= e(number_format((float)$investor['total_amount'])) ?></td>
                            <td><?= (int)$investor['investment_count'] ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        <?php endif; ?>
    </div>
<?php
    render_footer();
}

function render_admin(array $admin): void
{
    $settings = get_settings();
    $admins = all_admins();
    $users = all_users();

    render_header($admin, 'Admin');
?>
    <div class="card">
        <h2>Pools &amp; Rating Protection</h2>
        <form method="post">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="admin_save_trust">

            <label>
                <input type="checkbox" name="pools_enabled" value="1" <?= pools_enabled() ? 'checked' : '' ?>>
                Pools are on (off: the Pools tab is hidden, no new pools or investments; existing pools can still be matured or refunded)
            </label>

            <p class="muted">A rating is always saved with its comment, but it only counts toward someone's score when all of these hold:</p>

            <label for="rate_min_loan">Minimum loan size for a rating to count (credits)</label>
            <input type="number" id="rate_min_loan" name="rate_min_loan" min="0" step="1" value="<?= e($settings['rate_min_loan'] ?? '100') ?>">

            <label for="starting_credits">Starting credits for new accounts (0 = none)</label>
            <input type="number" id="starting_credits" name="starting_credits" min="0" step="1" value="<?= e($settings['starting_credits'] ?? (string)STARTING_CREDITS) ?>">

            <label>
                <input type="checkbox" name="rating_comments" value="1" <?= (($settings['rating_comments'] ?? '1') === '1') ? 'checked' : '' ?>>
                Rating comments on (off: no comment box, and existing comments are hidden - not deleted)
            </label>

            <label for="rate_min_credits">Rater must hold at least (credits)<?= (int)($settings['starting_credits'] ?? STARTING_CREDITS) > 0 ? ' &mdash; new accounts start with ' . (int)$settings['starting_credits'] . ', so keep this above that' : '' ?></label>
            <input type="number" id="rate_min_credits" name="rate_min_credits" min="0" step="1" value="<?= e($settings['rate_min_credits'] ?? '1500') ?>">

            <label for="rate_min_age_days">Rater's account at least this many days old</label>
            <input type="number" id="rate_min_age_days" name="rate_min_age_days" min="0" step="1" value="<?= e($settings['rate_min_age_days'] ?? '7') ?>">

            <p class="muted">Plus: only one rating per pair of accounts counts (repeat mini-loans between the same two accounts don't stack).</p>

            <label for="rate_prior_weight">Starting baseline weight (everyone starts at 3 stars with this weight; higher = harder to inflate)</label>
            <input type="number" id="rate_prior_weight" name="rate_prior_weight" min="0" max="100" step="0.1" value="<?= e($settings['rate_prior_weight'] ?? '1') ?>">

            <label for="auto_min_weight">Auto-lend: minimum trusted rating weight (a brand-new account's rating weighs 0.05, a top-rated user's 3)</label>
            <input type="number" id="auto_min_weight" name="auto_min_weight" min="0" step="0.1" value="<?= e($settings['auto_min_weight'] ?? '9') ?>">

            <p><button class="btn">Save Pool &amp; Rating Settings</button></p>
        </form>
    </div>

    <div class="card">
        <h2>Automatic Admin Lending</h2>

        <p class="muted">
            If enabled, open loan requests from users with very high weighted ratings can be automatically funded by the selected admin account.
        </p>

        <form method="post">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="admin_save_auto">

            <label>
                <input type="checkbox" name="auto_enabled" value="1"
                    <?= (($settings['auto_enabled'] ?? '0') === '1') ? 'checked' : '' ?>>
                Enable automatic admin lending
            </label>

            <label for="auto_admin_id">Funding admin account</label>
            <select id="auto_admin_id" name="auto_admin_id">
                <?php foreach ($admins as $adm): ?>
                    <option value="<?= (int)$adm['id'] ?>"
                        <?= ((int)($settings['auto_admin_id'] ?? 0) === (int)$adm['id']) ? 'selected' : '' ?>>
                        <?= e($adm['username']) ?>
                    </option>
                <?php endforeach; ?>
            </select>

            <label for="auto_min_rating">Minimum weighted rating</label>
            <input type="number" id="auto_min_rating" name="auto_min_rating" min="0" max="5" step="0.01"
                   value="<?= e($settings['auto_min_rating'] ?? '4.8') ?>" required>

            <label for="auto_min_count">Minimum number of ratings</label>
            <input type="number" id="auto_min_count" name="auto_min_count" min="0" step="1"
                   value="<?= e($settings['auto_min_count'] ?? '3') ?>" required>

            <label for="auto_max_amount">Maximum loan amount</label>
            <input type="number" id="auto_max_amount" name="auto_max_amount" min="0" step="1"
                   value="<?= e($settings['auto_max_amount'] ?? '2500') ?>" required>

            <label for="auto_max_interest">Maximum interest %</label>
            <input type="number" id="auto_max_interest" name="auto_max_interest" min="0" max="100" step="0.01"
                   value="<?= e($settings['auto_max_interest'] ?? '25') ?>" required>

            <p>
                <button class="btn">Save Auto-Lend Settings</button>
            </p>
        </form>

        <form method="post" onsubmit="return confirm('Run automatic lending scan on all open loans?');">
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="admin_run_auto">
            <button class="btn">Run Auto-Lend Scan Now</button>
        </form>
    </div>

    <div class="card">
        <h2>Users</h2>

        <div style="overflow-x:auto;">
            <table>
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Username</th>
                        <th>Admin</th>
                        <th>Credits</th>
                        <th>Weighted Rating</th>
                        <th>Joined</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($users as $u): ?>
                        <tr>
                            <td>#<?= (int)$u['id'] ?></td>
                            <td><?= e($u['username']) ?></td>
                            <td><?= $u['is_admin'] ? 'Yes' : 'No' ?></td>
                            <td><?= e(number_format((float)$u['credits'])) ?></td>
                            <td><?= e(rating_label($u)) ?></td>
                            <td><?= e(date('Y-m-d', (int)$u['created_at'])) ?></td>
                            <td>
                                <div class="actions">
                                    <form method="post" class="inline">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="action" value="admin_grant_credits">
                                        <input type="hidden" name="user_id" value="<?= (int)$u['id'] ?>">
                                        <input type="number" name="amount" min="1" step="1" value="1000" required
                                               style="width:110px;">
                                        <button class="btn small">Grant Credits</button>
                                    </form>

                                    <?php if ((int)$u['id'] !== (int)$admin['id']): ?>
                                        <form method="post" class="inline"
                                              onsubmit="return confirm('Change admin status for <?= e($u['username']) ?>?');">
                                            <?= csrf_field() ?>
                                            <input type="hidden" name="action" value="admin_toggle_admin">
                                            <input type="hidden" name="user_id" value="<?= (int)$u['id'] ?>">
                                            <input type="hidden" name="new_admin" value="<?= $u['is_admin'] ? 0 : 1 ?>">
                                            <button class="btn small <?= $u['is_admin'] ? 'danger' : '' ?>">
                                                <?= $u['is_admin'] ? 'Remove Admin' : 'Make Admin' ?>
                                            </button>
                                        </form>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
<?php
    render_footer();
}

/*
|--------------------------------------------------------------------------
| Bootstrap and router
|--------------------------------------------------------------------------
*/

$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https';
if (FORCE_HTTPS && PHP_SAPI !== 'cli') {
    if (!$isHttps) {
        header('Location: https://' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . ($_SERVER['REQUEST_URI'] ?? '/'), true, 301);
        exit;
    }
    header('Strict-Transport-Security: max-age=31536000');
}

if (!is_dir(DATA_DIR)) {
    if (!@mkdir(DATA_DIR, 0775, true)) {
        exit('Could not create data directory.');
    }
}

if (!file_exists(DATA_DIR . '/.htaccess')) {
    @file_put_contents(DATA_DIR . '/.htaccess', "Require all denied\nDeny from all\n");
}

if (!file_exists(DATA_DIR . '/index.html')) {
    @file_put_contents(DATA_DIR . '/index.html', '');
}

// Clean stale temp DB files older than 1 hour.
foreach ((glob(DATA_DIR . '/loan_depot_tmp_*.sqlite') ?: []) as $oldTemp) {
    if (is_file($oldTemp) && filemtime($oldTemp) < time() - 3600) {
        @unlink($oldTemp);
    }
}

$encryptionKey = hash('sha256', APP_SECRET, true);
$encDbPath = DATA_DIR . '/loan_depot.sqlite.enc';
$lockPath = DATA_DIR . '/loan_depot.lock';
$tempDbPath = DATA_DIR . '/loan_depot_tmp_' . date('Ymd_His') . '_' . bin2hex(random_bytes(6)) . '.sqlite';

$GLOBALS['DB'] = null;
$GLOBALS['DB_READY'] = false;
$GLOBALS['LOCK_HANDLE'] = @fopen($lockPath, 'c');

if (!$GLOBALS['LOCK_HANDLE'] || !flock($GLOBALS['LOCK_HANDLE'], LOCK_EX)) {
    http_response_code(500);
    exit('Loan Depot is busy. Please retry.');
}

register_shutdown_function(function () use ($encryptionKey, $encDbPath, $tempDbPath) {
    if (!empty($GLOBALS['DB'])) {
        $GLOBALS['DB'] = null;
    }

    if (!empty($GLOBALS['DB_READY']) && file_exists($tempDbPath)) {
        try {
            encrypt_file($tempDbPath, $encDbPath, $encryptionKey);
            @unlink($tempDbPath);
        } catch (Throwable $e) {
            @unlink($tempDbPath);
            error_log('Loan Depot encryption failed: ' . $e->getMessage());
        }
    } else {
        @unlink($tempDbPath);
    }

    if (!empty($GLOBALS['LOCK_HANDLE'])) {
        @flock($GLOBALS['LOCK_HANDLE'], LOCK_UN);
        @fclose($GLOBALS['LOCK_HANDLE']);
    }
});

try {
    if (file_exists($encDbPath)) {
        decrypt_file($encDbPath, $tempDbPath, $encryptionKey);
    }

    $pdo = new PDO('sqlite:' . $tempDbPath);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->exec('PRAGMA foreign_keys = ON');

    init_schema($pdo);

    $GLOBALS['DB'] = $pdo;
    $GLOBALS['DB_READY'] = true;
} catch (Throwable $e) {
    http_response_code(500);
    exit('Could not initialize encrypted Loan Depot database. If APP_SECRET changed, the existing encrypted database cannot be read.');
}

session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'domain' => '',
    'secure' => $isHttps,   // cookie only over https when the site is on https
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: same-origin');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_csrf();
    handle_post();
}

$user = current_user();
$page = (string)($_GET['page'] ?? ($user ? 'dashboard' : 'login'));

switch ($page) {
    case 'login':
        if ($user) {
            redirect(url(['page' => 'dashboard']));
        }
        render_login();
        break;

    case 'register':
        if ($user) {
            redirect(url(['page' => 'dashboard']));
        }
        render_register();
        break;

    case 'dashboard':
        $user = require_user();
        render_dashboard($user);
        break;

    case 'loan':
        $user = require_user();
        $loanId = (int)($_GET['id'] ?? 0);
        $loan = fetch_loan_full($loanId);

        if (!$loan) {
            flash('Loan not found.');
            redirect(url(['page' => 'dashboard']));
        }

        render_loan($user, $loan);
        break;

    case 'pools':
        $user = require_user();
        if (!pools_enabled() && !$user['is_admin'] && !user_has_pool_stake((int)$user['id'])) {
            redirect(url(['page' => 'dashboard']));
        }
        render_pools($user);
        break;

    case 'pool':
        $user = require_user();
        $poolId = (int)($_GET['id'] ?? 0);
        $pool = fetch_pool_full($poolId);

        if (!$pool || (!pools_enabled() && !$user['is_admin'] && !user_has_pool_stake((int)$user['id'], $poolId))) {
            flash('Pool not found.');
            redirect(url(['page' => 'pools']));
        }

        render_pool($user, $pool);
        break;

    case 'admin':
        $admin = require_admin();
        render_admin($admin);
        break;

    default:
        redirect(url(['page' => $user ? 'dashboard' : 'login']));
}