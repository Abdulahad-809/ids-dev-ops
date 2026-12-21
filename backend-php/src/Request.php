<?php

declare(strict_types=1);

namespace Sentinel;

/**
 * Minimal immutable HTTP request, so the app can be tested without a web server.
 */
final class Request
{
    /**
     * @param array<string, string> $query
     * @param array<string, string> $headers   lower-cased header names
     * @param array<string, array{name: string, tmp_name: string, error: int, size: int}> $files
     */
    public function __construct(
        public readonly string $method,
        public readonly string $path,
        public readonly array $query = [],
        public readonly array $headers = [],
        public readonly string $body = '',
        public readonly array $files = [],
    ) {
    }

    public static function fromGlobals(): self
    {
        $headers = [];
        foreach ($_SERVER as $key => $value) {
            if (str_starts_with((string) $key, 'HTTP_')) {
                $headers[strtolower(str_replace('_', '-', substr((string) $key, 5)))] = (string) $value;
            }
        }
        if (isset($_SERVER['CONTENT_TYPE'])) {
            $headers['content-type'] = (string) $_SERVER['CONTENT_TYPE'];
        }
        if (!isset($headers['authorization']) && isset($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
            $headers['authorization'] = (string) $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
        }

        $files = [];
        foreach ($_FILES as $field => $file) {
            if (is_array($file) && is_string($file['name'] ?? null)) {
                $files[(string) $field] = [
                    'name' => (string) $file['name'],
                    'tmp_name' => (string) $file['tmp_name'],
                    'error' => (int) $file['error'],
                    'size' => (int) $file['size'],
                ];
            }
        }

        $query = [];
        foreach ($_GET as $k => $v) {
            if (is_string($v)) {
                $query[(string) $k] = $v;
            }
        }

        $path = parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
        $path = is_string($path) ? rtrim($path, '/') : '';

        return new self(
            strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')),
            $path === '' ? '/' : $path,
            $query,
            $headers,
            (string) file_get_contents('php://input'),
            $files,
        );
    }

    public function header(string $name): ?string
    {
        return $this->headers[strtolower($name)] ?? null;
    }

    /**
     * @return array<string, mixed>
     */
    public function json(): array
    {
        if ($this->body === '') {
            return [];
        }
        $data = json_decode($this->body, true);
        if (!is_array($data)) {
            throw new HttpException(400, 'Request body must be a JSON object.');
        }
        /** @var array<string, mixed> $data */
        return $data;
    }

    public function bearerToken(): ?string
    {
        $auth = $this->header('authorization');
        if ($auth !== null && preg_match('/^Bearer\s+(\S+)$/i', $auth, $m) === 1) {
            return $m[1];
        }
        return null;
    }
}
