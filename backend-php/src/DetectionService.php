<?php

declare(strict_types=1);

namespace Sentinel;

use PDO;

/**
 * Core business logic: validates input, orchestrates the ML service and
 * stores every analysis as a detection record owned by the user.
 */
final class DetectionService
{
    private const MAX_STORED_RESULTS = 1000;

    /** @var list<string>|null */
    private ?array $features = null;

    public function __construct(
        private readonly PDO $pdo,
        private readonly MlClient $ml,
        private readonly int $chunkSize = 5000,
    ) {
    }

    /**
     * Model feature names, fetched once from the ML service.
     *
     * @return list<string>
     */
    public function features(): array
    {
        if ($this->features === null) {
            $data = $this->ml->get('/features');
            $features = $data['features'] ?? null;
            if (!is_array($features) || $features === []) {
                throw new HttpException(502, 'ML service did not return a feature list.');
            }
            $this->features = array_values(array_map('strval', $features));
        }
        return $this->features;
    }

    /**
     * Analyse one flow. Features not supplied are treated as 0 by the model.
     *
     * @param array<mixed> $features
     * @return array<string, mixed>
     */
    public function analyzeFlow(int $userId, array $features, string $label): array
    {
        if ($features === [] || array_is_list($features)) {
            throw new HttpException(422, 'features must be a non-empty object of {"feature name": number}.');
        }
        $known = array_flip($this->features());
        $flow = [];
        foreach ($features as $name => $value) {
            $name = trim((string) $name);
            if (in_array($name, Detection::IGNORED_COLUMNS, true) || in_array($name, Detection::LABEL_COLUMNS, true)) {
                continue;
            }
            if (!isset($known[$name])) {
                throw new HttpException(422, sprintf('Unknown feature "%s".', $name));
            }
            $number = Detection::toFinite($value);
            if ($number === null) {
                throw new HttpException(422, sprintf('Feature "%s" must be a finite number.', $name));
            }
            $flow[$name] = $number;
        }
        if ($flow === []) {
            throw new HttpException(422, 'Supply at least one model feature.');
        }

        $result = $this->predict([$flow])[0];
        $label = trim($label) !== '' ? mb_substr(trim($label), 0, 120) : 'Custom flow';

        $id = $this->store($userId, 'single', $label, $result['prediction'], $result['attack_probability'],
            $result['risk'], 1, $result['prediction'] === 'ATTACK' ? 1 : 0,
            ['features' => $flow, 'result' => $result]);

        return $this->get($userId, $id);
    }

    /**
     * Analyse every flow in a CICIDS CSV file.
     *
     * @return array<string, mixed>
     */
    public function analyzeCsv(int $userId, string $path, string $filename): array
    {
        $started = microtime(true);
        $parsed = FlowCsvParser::parse($path, $this->features());

        $results = [];
        foreach ($parsed['invalidRows'] as $row) {
            $results[$row] = [
                'row' => $row,
                'prediction' => 'INVALID',
                'error' => 'Row contains missing, non-numeric or infinite values.',
            ];
        }
        $predictions = [];
        foreach (array_chunk($parsed['flows'], max(1, $this->chunkSize)) as $chunk) {
            array_push($predictions, ...$this->predict($chunk));
        }
        $yTrue = $yPred = [];
        foreach ($parsed['flowRows'] as $i => $row) {
            $r = ['row' => $row] + $predictions[$i];
            if (isset($parsed['labels'][$row])) {
                $r['actual'] = $parsed['labels'][$row] === 1 ? 'ATTACK' : 'BENIGN';
                $yTrue[] = $parsed['labels'][$row];
                $yPred[] = $r['prediction'] === 'ATTACK' ? 1 : 0;
            }
            $results[$row] = $r;
        }
        ksort($results);

        $valid = count($parsed['flows']);
        $attacks = count(array_filter($predictions, static fn (array $p): bool => $p['prediction'] === 'ATTACK'));
        $riskCounts = [];
        foreach ($predictions as $p) {
            $riskCounts[$p['risk']] = ($riskCounts[$p['risk']] ?? 0) + 1;
        }
        $summary = [
            'file' => $filename,
            'rows' => $parsed['total'],
            'valid_rows' => $valid,
            'invalid_rows' => count($parsed['invalidRows']),
            'attacks' => $attacks,
            'benign' => $valid - $attacks,
            'risk_counts' => $riskCounts,
            'seconds' => round(microtime(true) - $started, 3),
        ];
        if ($yTrue !== []) {
            $summary['metrics'] = Detection::metrics($yTrue, $yPred);
            $summary['labelled_rows'] = count($yTrue);
        }

        // Attacks first (highest probability first), so the stored top rows are the relevant ones.
        $ordered = array_values($results);
        usort($ordered, static function (array $a, array $b): int {
            $aAttack = $a['prediction'] === 'ATTACK' ? 0 : 1;
            $bAttack = $b['prediction'] === 'ATTACK' ? 0 : 1;
            return [$aAttack, -($a['attack_probability'] ?? 0)] <=> [$bAttack, -($b['attack_probability'] ?? 0)];
        });

        $share = $valid > 0 ? round($attacks / $valid, 4) : 0.0;
        $id = $this->store($userId, 'batch', mb_substr($filename, 0, 120), $attacks > 0 ? 'ATTACK' : 'BENIGN',
            $share, Detection::riskLevel($share), $valid, $attacks, [
                'summary' => $summary,
                'results' => array_slice($ordered, 0, self::MAX_STORED_RESULTS),
                'truncated' => count($ordered) > self::MAX_STORED_RESULTS,
            ]);

        return $this->get($userId, $id);
    }

    /**
     * @return array{items: list<array<string, mixed>>, total: int, page: int, per_page: int}
     */
    public function list(int $userId, int $page, int $perPage, ?string $prediction): array
    {
        $page = max(1, $page);
        $perPage = min(100, max(1, $perPage));
        $where = 'user_id = :uid';
        $params = [':uid' => $userId];
        if ($prediction !== null && in_array(strtoupper($prediction), ['ATTACK', 'BENIGN'], true)) {
            $where .= ' AND prediction = :pred';
            $params[':pred'] = strtoupper($prediction);
        }

        $count = $this->pdo->prepare("SELECT COUNT(*) FROM detections WHERE $where");
        $count->execute($params);

        $stmt = $this->pdo->prepare(
            "SELECT id, kind, label, prediction, attack_probability, risk, flows, attacks, created_at
             FROM detections WHERE $where ORDER BY id DESC LIMIT :limit OFFSET :offset"
        );
        foreach ($params as $k => $v) {
            $stmt->bindValue($k, $v);
        }
        $stmt->bindValue(':limit', $perPage, PDO::PARAM_INT);
        $stmt->bindValue(':offset', ($page - 1) * $perPage, PDO::PARAM_INT);
        $stmt->execute();

        /** @var list<array<string, mixed>> $rows */
        $rows = $stmt->fetchAll();
        return [
            'items' => array_map([$this, 'format'], $rows),
            'total' => (int) $count->fetchColumn(),
            'page' => $page,
            'per_page' => $perPage,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function get(int $userId, int $id): array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM detections WHERE id = ? AND user_id = ?');
        $stmt->execute([$id, $userId]);
        /** @var array<string, mixed>|false $row */
        $row = $stmt->fetch();
        if ($row === false) {
            throw new HttpException(404, 'Detection record not found.');
        }
        $record = $this->format($row);
        $record['details'] = json_decode((string) $row['details'], true);
        return $record;
    }

    public function delete(int $userId, int $id): void
    {
        $stmt = $this->pdo->prepare('DELETE FROM detections WHERE id = ? AND user_id = ?');
        $stmt->execute([$id, $userId]);
        if ($stmt->rowCount() === 0) {
            throw new HttpException(404, 'Detection record not found.');
        }
    }

    /**
     * @return array{records: int, flows: int, attacks: int, benign: int, attack_rate: float}
     */
    public function stats(int $userId): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT COUNT(*) AS records, COALESCE(SUM(flows), 0) AS flows, COALESCE(SUM(attacks), 0) AS attacks
             FROM detections WHERE user_id = ?'
        );
        $stmt->execute([$userId]);
        /** @var array{records: int|string, flows: int|string, attacks: int|string} $row */
        $row = $stmt->fetch();
        $flows = (int) $row['flows'];
        $attacks = (int) $row['attacks'];
        return [
            'records' => (int) $row['records'],
            'flows' => $flows,
            'attacks' => $attacks,
            'benign' => $flows - $attacks,
            'attack_rate' => $flows > 0 ? round($attacks / $flows, 4) : 0.0,
        ];
    }

    /**
     * Ask the ML service for predictions; risk levels are decided here in PHP.
     *
     * @param list<array<string, float>> $flows
     * @return list<array{prediction: string, attack_probability: float, confidence: float, risk: string}>
     */
    private function predict(array $flows): array
    {
        $data = $this->ml->post('/predict', ['flows' => $flows]);
        $results = $data['results'] ?? null;
        if (!is_array($results) || count($results) !== count($flows)) {
            throw new HttpException(502, 'ML service returned an unexpected number of results.');
        }
        $out = [];
        foreach ($results as $r) {
            if (!is_array($r) || !in_array($r['prediction'] ?? null, ['ATTACK', 'BENIGN', 'INVALID'], true)) {
                throw new HttpException(502, 'ML service returned a malformed result.');
            }
            if ($r['prediction'] === 'INVALID') {
                throw new HttpException(422, 'The ML service rejected the flow values.');
            }
            $p = round((float) ($r['attack_probability'] ?? 0), 4);
            $out[] = [
                'prediction' => $p >= 0.5 ? 'ATTACK' : 'BENIGN',
                'attack_probability' => $p,
                'confidence' => round(max($p, 1 - $p), 4),
                'risk' => Detection::riskLevel($p),
            ];
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $details
     */
    private function store(int $userId, string $kind, string $label, string $prediction, float $probability,
        string $risk, int $flows, int $attacks, array $details): int
    {
        $this->pdo->prepare(
            'INSERT INTO detections (user_id, kind, label, prediction, attack_probability, risk, flows, attacks, details, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
        )->execute([$userId, $kind, $label, $prediction, $probability, $risk, $flows, $attacks,
            (string) json_encode($details, JSON_PRESERVE_ZERO_FRACTION), gmdate('c')]);
        return (int) $this->pdo->lastInsertId();
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function format(array $row): array
    {
        return [
            'id' => (int) $row['id'],
            'kind' => (string) $row['kind'],
            'label' => (string) $row['label'],
            'prediction' => (string) $row['prediction'],
            'attack_probability' => (float) $row['attack_probability'],
            'risk' => (string) $row['risk'],
            'flows' => (int) $row['flows'],
            'attacks' => (int) $row['attacks'],
            'created_at' => (string) $row['created_at'],
        ];
    }
}
