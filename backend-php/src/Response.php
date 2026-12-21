<?php

declare(strict_types=1);

namespace Sentinel;

final class Response
{
    /**
     * @param array<string, string> $headers
     */
    public function __construct(
        public readonly int $status,
        public readonly string $body = '',
        public array $headers = [],
    ) {
    }

    public static function json(mixed $data, int $status = 200): self
    {
        return new self(
            $status,
            (string) json_encode($data, JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION),
            ['Content-Type' => 'application/json; charset=utf-8'],
        );
    }

    /**
     * Decoded JSON body (used by tests).
     *
     * @return array<string, mixed>
     */
    public function data(): array
    {
        $decoded = json_decode($this->body, true);
        /** @var array<string, mixed> $result */
        $result = is_array($decoded) ? $decoded : [];
        return $result;
    }

    public function send(): void
    {
        http_response_code($this->status);
        foreach ($this->headers as $name => $value) {
            header($name . ': ' . $value);
        }
        echo $this->body;
    }
}
