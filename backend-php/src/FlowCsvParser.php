<?php

declare(strict_types=1);

namespace Sentinel;

/**
 * Reads a CICIDS 2017 / CICFlowMeter CSV and validates every row.
 *
 * - column names are trimmed (raw CICIDS headers have leading spaces)
 * - all model features must be present (Destination Port and Label are not features)
 * - a row with any empty / non-numeric / infinite feature value is INVALID
 * - an optional Label (attack name) or Target (0/1) column gives ground truth
 */
final class FlowCsvParser
{
    /**
     * @param list<string> $features model feature names, in model order
     * @return array{
     *     total: int,
     *     flows: list<array<string, float>>,
     *     flowRows: list<int>,
     *     invalidRows: list<int>,
     *     labels: array<int, int>
     * }
     */
    public static function parse(string $path, array $features): array
    {
        $fh = @fopen($path, 'rb');
        if ($fh === false) {
            throw new HttpException(400, 'Could not read the uploaded file.');
        }

        try {
            $header = fgetcsv($fh, null, ',', '"', '');
            if ($header === false || $header === [null]) {
                throw new HttpException(400, 'The CSV file is empty.');
            }
            $header = array_map(
                static fn (?string $h): string => trim(preg_replace('/^\xEF\xBB\xBF/', '', (string) $h) ?? ''),
                $header,
            );
            $index = array_flip($header);

            $missing = array_values(array_filter($features, static fn (string $f): bool => !isset($index[$f])));
            if ($missing !== []) {
                $preview = implode(', ', array_slice($missing, 0, 5)) . (count($missing) > 5 ? ' ...' : '');
                throw new HttpException(422, sprintf('Missing %d required feature(s): %s', count($missing), $preview));
            }
            $labelCol = $index['Label'] ?? null;
            $targetCol = $index['Target'] ?? null;

            $flows = $flowRows = $invalidRows = [];
            $labels = [];
            $row = -1;
            while (($cells = fgetcsv($fh, null, ',', '"', '')) !== false) {
                if ($cells === [null]) {
                    continue; // blank line
                }
                $row++;
                $flow = [];
                foreach ($features as $f) {
                    $value = Detection::toFinite($cells[$index[$f]] ?? null);
                    if ($value === null) {
                        $invalidRows[] = $row;
                        continue 2;
                    }
                    $flow[$f] = $value;
                }
                $flows[] = $flow;
                $flowRows[] = $row;

                if ($labelCol !== null && isset($cells[$labelCol]) && trim((string) $cells[$labelCol]) !== '') {
                    $labels[$row] = Detection::binaryLabel((string) $cells[$labelCol]);
                } elseif ($targetCol !== null && ($t = Detection::toFinite($cells[$targetCol] ?? null)) !== null) {
                    $labels[$row] = (int) $t === 1 ? 1 : 0;
                }
            }
        } finally {
            fclose($fh);
        }

        if ($row < 0) {
            throw new HttpException(400, 'The CSV file has no data rows.');
        }

        return [
            'total' => $row + 1,
            'flows' => $flows,
            'flowRows' => $flowRows,
            'invalidRows' => $invalidRows,
            'labels' => $labels,
        ];
    }
}
