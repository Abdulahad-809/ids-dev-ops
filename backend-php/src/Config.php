<?php

declare(strict_types=1);

namespace Sentinel;

/**
 * Runtime configuration, read from environment variables (see .env.example).
 */
final class Config
{
    /**
     * @param list<string> $corsOrigins
     */
    public function __construct(
        public readonly string $dbPath = ':memory:',
        public readonly string $mlServiceUrl = 'http://ml-service:5000',
        public readonly array $corsOrigins = ['*'],
        public readonly int $tokenTtlHours = 24,
        public readonly string $version = 'dev',
        public readonly int $mlChunkSize = 5000,
    ) {
    }

    public static function fromEnv(): self
    {
        $env = static fn (string $key, string $default): string =>
            ($v = getenv($key)) !== false && $v !== '' ? $v : $default;

        $origins = array_values(array_filter(array_map(
            'trim',
            explode(',', $env('CORS_ALLOWED_ORIGINS', '*')),
        ), static fn (string $o): bool => $o !== ''));

        return new self(
            dbPath: $env('DB_PATH', '/var/www/data/sentinel.sqlite'),
            mlServiceUrl: rtrim($env('ML_SERVICE_URL', 'http://ml-service:5000'), '/'),
            corsOrigins: $origins ?: ['*'],
            tokenTtlHours: max(1, (int) $env('TOKEN_TTL_HOURS', '24')),
            version: $env('APP_VERSION', 'dev'),
        );
    }
}
