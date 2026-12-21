<?php

declare(strict_types=1);

namespace Sentinel;

use PDO;

/**
 * User registration, login and bearer-token sessions.
 *
 * Passwords are stored with password_hash(); tokens are random 256-bit values
 * and only their SHA-256 hash is stored, so a database leak does not leak
 * usable sessions.
 */
final class AuthService
{
    public function __construct(private readonly PDO $pdo, private readonly int $ttlHours = 24)
    {
    }

    /**
     * @return array{token: string, expires_at: int, user: array{id: int, name: string, email: string}}
     */
    public function register(string $name, string $email, string $password): array
    {
        $name = trim($name);
        $email = strtolower(trim($email));
        $len = mb_strlen($name);
        if ($len < 2 || $len > 80) {
            throw new HttpException(422, 'Name must be 2 to 80 characters.');
        }
        if (filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            throw new HttpException(422, 'Enter a valid email address.');
        }
        if (strlen($password) < 8) {
            throw new HttpException(422, 'Password must be at least 8 characters.');
        }

        $exists = $this->pdo->prepare('SELECT 1 FROM users WHERE email = ?');
        $exists->execute([$email]);
        if ($exists->fetchColumn() !== false) {
            throw new HttpException(409, 'An account with this email already exists.');
        }

        $stmt = $this->pdo->prepare(
            'INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)'
        );
        $stmt->execute([$name, $email, password_hash($password, PASSWORD_DEFAULT), gmdate('c')]);

        return $this->issueToken(['id' => (int) $this->pdo->lastInsertId(), 'name' => $name, 'email' => $email]);
    }

    /**
     * @return array{token: string, expires_at: int, user: array{id: int, name: string, email: string}}
     */
    public function login(string $email, string $password): array
    {
        $stmt = $this->pdo->prepare('SELECT id, name, email, password_hash FROM users WHERE email = ?');
        $stmt->execute([strtolower(trim($email))]);
        /** @var array{id: int|string, name: string, email: string, password_hash: string}|false $row */
        $row = $stmt->fetch();
        if ($row === false || !password_verify($password, $row['password_hash'])) {
            throw new HttpException(401, 'Invalid email or password.');
        }
        return $this->issueToken(['id' => (int) $row['id'], 'name' => $row['name'], 'email' => $row['email']]);
    }

    /**
     * @return array{id: int, name: string, email: string}|null
     */
    public function userForToken(?string $token): ?array
    {
        if ($token === null || $token === '') {
            return null;
        }
        $stmt = $this->pdo->prepare(
            'SELECT u.id, u.name, u.email FROM api_tokens t JOIN users u ON u.id = t.user_id
             WHERE t.token_hash = ? AND t.expires_at > ?'
        );
        $stmt->execute([hash('sha256', $token), time()]);
        /** @var array{id: int|string, name: string, email: string}|false $row */
        $row = $stmt->fetch();
        return $row === false ? null : ['id' => (int) $row['id'], 'name' => $row['name'], 'email' => $row['email']];
    }

    public function logout(string $token): void
    {
        $this->pdo->prepare('DELETE FROM api_tokens WHERE token_hash = ?')->execute([hash('sha256', $token)]);
    }

    /**
     * @param array{id: int, name: string, email: string} $user
     * @return array{token: string, expires_at: int, user: array{id: int, name: string, email: string}}
     */
    private function issueToken(array $user): array
    {
        $this->pdo->prepare('DELETE FROM api_tokens WHERE expires_at <= ?')->execute([time()]);
        $token = bin2hex(random_bytes(32));
        $expires = time() + $this->ttlHours * 3600;
        $this->pdo->prepare(
            'INSERT INTO api_tokens (user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?)'
        )->execute([$user['id'], hash('sha256', $token), $expires, gmdate('c')]);

        return ['token' => $token, 'expires_at' => $expires, 'user' => $user];
    }
}
