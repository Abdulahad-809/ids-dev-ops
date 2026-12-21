<?php

declare(strict_types=1);

namespace Sentinel;

/**
 * MlClient over HTTP (curl), used in production:
 * PHP -> http://ml-service:5000 on the Docker bridge network.
 */
final class HttpMlClient implements MlClient
{
    public function __construct(private readonly string $baseUrl, private readonly int $timeoutSeconds = 120)
    {
    }

    public function get(string $path): array
    {
        return $this->request('GET', $path, null);
    }

    public function post(string $path, array $payload): array
    {
        return $this->request('POST', $path, (string) json_encode($payload, JSON_PRESERVE_ZERO_FRACTION));
    }

    /**
     * @return array<string, mixed>
     */
    private function request(string $method, string $path, ?string $body): array
    {
        $ch = curl_init($this->baseUrl . $path);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Accept: application/json'],
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => $this->timeoutSeconds,
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }

        $raw = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        if (!is_string($raw) || $status === 0) {
            throw new HttpException(502, 'ML inference service is unreachable.');
        }

        $data = json_decode($raw, true);
        if (!is_array($data)) {
            throw new HttpException(502, 'ML inference service returned an invalid response.');
        }
        /** @var array<string, mixed> $data */
        if ($status >= 400) {
            $message = is_string($data['error'] ?? null) ? $data['error'] : 'ML inference failed.';
            throw new HttpException($status >= 500 ? 502 : 422, $message);
        }
        return $data;
    }
}
