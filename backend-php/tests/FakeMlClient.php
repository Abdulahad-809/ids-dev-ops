<?php

declare(strict_types=1);

namespace Sentinel\Tests;

use Sentinel\HttpException;
use Sentinel\MlClient;

/**
 * Stand-in for the Python ML service: a flow is an attack when its
 * "Bwd Packet Length Max" exceeds 1000 bytes.
 */
final class FakeMlClient implements MlClient
{
    public const FEATURES = ['Flow Duration', 'Bwd Packet Length Max', 'Flow Bytes/s'];

    public bool $down = false;
    public int $predictCalls = 0;

    public function get(string $path): array
    {
        if ($this->down) {
            throw new HttpException(502, 'ML inference service is unreachable.');
        }
        return match ($path) {
            '/health' => ['status' => 'ok'],
            '/features' => ['features' => self::FEATURES],
            '/model' => ['type' => 'RandomForestClassifier', 'n_features' => 3],
            '/samples' => ['demo' => ['name' => 'Demo', 'expected' => 'BENIGN', 'features' => ['Flow Duration' => 1.0]]],
            default => throw new HttpException(404, 'not found'),
        };
    }

    public function post(string $path, array $payload): array
    {
        if ($this->down) {
            throw new HttpException(502, 'ML inference service is unreachable.');
        }
        $this->predictCalls++;
        /** @var list<array<string, float>> $flows */
        $flows = $payload['flows'];
        $results = [];
        foreach ($flows as $i => $flow) {
            $p = ($flow['Bwd Packet Length Max'] ?? 0) > 1000 ? 0.9 : 0.1;
            $results[] = ['row' => $i, 'prediction' => $p >= 0.5 ? 'ATTACK' : 'BENIGN', 'attack_probability' => $p];
        }
        return ['results' => $results];
    }
}
