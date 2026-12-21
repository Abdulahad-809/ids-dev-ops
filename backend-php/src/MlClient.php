<?php

declare(strict_types=1);

namespace Sentinel;

/**
 * Talks to the Python ML inference microservice (ml-service/app.py).
 */
interface MlClient
{
    /**
     * @return array<string, mixed>
     */
    public function get(string $path): array;

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function post(string $path, array $payload): array;
}
