<?php

declare(strict_types=1);

namespace Sentinel\Tests;

use PHPUnit\Framework\TestCase;
use Sentinel\Detection;
use Sentinel\FlowCsvParser;
use Sentinel\HttpException;

final class DetectionTest extends TestCase
{
    public function testRiskLevels(): void
    {
        self::assertSame('Low', Detection::riskLevel(0.0));
        self::assertSame('Medium', Detection::riskLevel(0.3));
        self::assertSame('High', Detection::riskLevel(0.6));
        self::assertSame('Critical', Detection::riskLevel(0.95));
    }

    public function testRiskLevelRejectsBadProbability(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        Detection::riskLevel(1.5);
    }

    public function testBinaryLabel(): void
    {
        self::assertSame(0, Detection::binaryLabel(' benign '));
        self::assertSame(1, Detection::binaryLabel('DDoS'));
        self::assertSame(1, Detection::binaryLabel('PortScan'));
    }

    public function testToFinite(): void
    {
        self::assertSame(12.5, Detection::toFinite('12.5'));
        self::assertSame(3.0, Detection::toFinite(3));
        self::assertNull(Detection::toFinite(''));
        self::assertNull(Detection::toFinite('abc'));
        self::assertNull(Detection::toFinite('inf'));
        self::assertNull(Detection::toFinite('Infinity'));
        self::assertNull(Detection::toFinite(INF));
        self::assertNull(Detection::toFinite(NAN));
        self::assertNull(Detection::toFinite(null));
    }

    public function testMetrics(): void
    {
        $m = Detection::metrics([1, 1, 0, 0], [1, 0, 1, 0]);
        self::assertSame(0.5, $m['accuracy']);
        self::assertSame(0.5, $m['precision']);
        self::assertSame(0.5, $m['recall']);
        self::assertSame(['tn' => 1, 'fp' => 1, 'fn' => 1, 'tp' => 1], $m['confusion_matrix']);

        $perfect = Detection::metrics([0, 1], [0, 1]);
        self::assertSame(1.0, $perfect['f1_score']);

        $none = Detection::metrics([1, 0], [0, 0]);
        self::assertSame(0.0, $none['precision']);
        self::assertSame(0.0, $none['f1_score']);
    }

    public function testMetricsLengthMismatch(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        Detection::metrics([1], [1, 0]);
    }

    public function testCsvParserCleansHeadersAndFlagsInvalidRows(): void
    {
        $path = self::csv(
            " Destination Port, Flow Duration, Bwd Packet Length Max,Flow Bytes/s, Label\n" .
            "80,100,5000,12.5,DDoS\n" .
            "53,30,104,9,BENIGN\n" .
            "443,10,20,inf,BENIGN\n" .
            "\n" .
            "22,5,abc,1,BENIGN\n"
        );
        $parsed = FlowCsvParser::parse($path, FakeMlClient::FEATURES);

        self::assertSame(4, $parsed['total']);
        self::assertSame([0, 1], $parsed['flowRows']);
        self::assertSame([2, 3], $parsed['invalidRows']);
        self::assertSame([0 => 1, 1 => 0], $parsed['labels']);
        self::assertSame(
            ['Flow Duration' => 100.0, 'Bwd Packet Length Max' => 5000.0, 'Flow Bytes/s' => 12.5],
            $parsed['flows'][0],
        );
    }

    public function testCsvParserReportsMissingFeatures(): void
    {
        $this->expectException(HttpException::class);
        $this->expectExceptionMessage('Missing 2 required feature(s)');
        FlowCsvParser::parse(self::csv("Flow Duration,Other\n1,2\n"), FakeMlClient::FEATURES);
    }

    public function testCsvParserRejectsEmptyFile(): void
    {
        $this->expectException(HttpException::class);
        FlowCsvParser::parse(self::csv(''), FakeMlClient::FEATURES);
    }

    public static function csv(string $content): string
    {
        $path = (string) tempnam(sys_get_temp_dir(), 'ids');
        file_put_contents($path, $content);
        return $path;
    }
}
