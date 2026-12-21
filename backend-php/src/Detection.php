<?php

declare(strict_types=1);

namespace Sentinel;

/**
 * Pure detection logic: risk levels, value validation and classification metrics.
 * Mirrors the preprocessing used to train the CICIDS 2017 model.
 */
final class Detection
{
    public const LABEL_COLUMNS = ['Label', 'Target'];
    public const IGNORED_COLUMNS = ['Destination Port'];

    public static function riskLevel(float $attackProbability): string
    {
        if ($attackProbability < 0.0 || $attackProbability > 1.0) {
            throw new \InvalidArgumentException('Probability must be between 0 and 1');
        }
        return match (true) {
            $attackProbability >= 0.85 => 'Critical',
            $attackProbability >= 0.5 => 'High',
            $attackProbability >= 0.25 => 'Medium',
            default => 'Low',
        };
    }

    /** BENIGN -> 0, any attack name -> 1 (same rule as the notebook). */
    public static function binaryLabel(string $label): int
    {
        return strtoupper(trim($label)) === 'BENIGN' ? 0 : 1;
    }

    /**
     * A finite number, or null for empty / non-numeric / inf / nan values.
     */
    public static function toFinite(mixed $value): ?float
    {
        if (is_int($value) || is_float($value)) {
            $number = (float) $value;
        } elseif (is_string($value) && is_numeric(trim($value))) {
            $number = (float) trim($value);
        } else {
            return null;
        }
        return is_finite($number) ? $number : null;
    }

    /**
     * @param list<int> $yTrue
     * @param list<int> $yPred
     * @return array{accuracy: float, precision: float, recall: float, f1_score: float,
     *               confusion_matrix: array{tn: int, fp: int, fn: int, tp: int}}
     */
    public static function metrics(array $yTrue, array $yPred): array
    {
        if (count($yTrue) !== count($yPred)) {
            throw new \InvalidArgumentException('yTrue and yPred must have the same length');
        }
        if ($yTrue === []) {
            throw new \InvalidArgumentException('Cannot compute metrics on empty input');
        }
        $tp = $tn = $fp = $fn = 0;
        foreach ($yTrue as $i => $t) {
            $p = $yPred[$i];
            if ($t === 1 && $p === 1) {
                $tp++;
            } elseif ($t === 0 && $p === 0) {
                $tn++;
            } elseif ($t === 0) {
                $fp++;
            } else {
                $fn++;
            }
        }
        $precision = ($tp + $fp) > 0 ? (float) $tp / ($tp + $fp) : 0.0;
        $recall = ($tp + $fn) > 0 ? (float) $tp / ($tp + $fn) : 0.0;
        $f1 = ($precision + $recall) > 0 ? 2 * $precision * $recall / ($precision + $recall) : 0.0;

        return [
            'accuracy' => (float) ($tp + $tn) / count($yTrue),
            'precision' => $precision,
            'recall' => $recall,
            'f1_score' => $f1,
            'confusion_matrix' => ['tn' => $tn, 'fp' => $fp, 'fn' => $fn, 'tp' => $tp],
        ];
    }
}
