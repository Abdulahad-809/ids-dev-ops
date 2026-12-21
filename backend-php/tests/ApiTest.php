<?php

declare(strict_types=1);

namespace Sentinel\Tests;

use PHPUnit\Framework\TestCase;
use Sentinel\App;
use Sentinel\Config;
use Sentinel\Database;
use Sentinel\Request;
use Sentinel\Response;

/**
 * Exercises the whole REST API in-process (in-memory SQLite + fake ML service).
 */
final class ApiTest extends TestCase
{
    private App $app;
    private FakeMlClient $ml;

    protected function setUp(): void
    {
        $this->ml = new FakeMlClient();
        $this->app = new App(new Config(corsOrigins: ['http://localhost:3000']), new Database(':memory:'), $this->ml);
    }

    /**
     * @param array<string, mixed>|null $json
     * @param array<string, string> $headers
     * @param array<string, array{name: string, tmp_name: string, error: int, size: int}> $files
     * @param array<string, string> $query
     */
    private function call(string $method, string $path, ?array $json = null, ?string $token = null,
        array $headers = [], array $files = [], array $query = []): Response
    {
        if ($token !== null) {
            $headers['authorization'] = 'Bearer ' . $token;
        }
        return $this->app->handle(new Request($method, $path, $query, $headers,
            $json === null ? '' : (string) json_encode($json), $files));
    }

    private function registerUser(string $email = 'analyst@example.com'): string
    {
        $r = $this->call('POST', '/api/auth/register', ['name' => 'Analyst', 'email' => $email, 'password' => 'secret123']);
        self::assertSame(201, $r->status);
        return (string) $r->data()['token'];
    }

    public function testHealthReportsMlStatus(): void
    {
        $r = $this->call('GET', '/api/health');
        self::assertSame(200, $r->status);
        self::assertSame('ok', $r->data()['ml_service']);

        $this->ml->down = true;
        $r = $this->call('GET', '/api/health');
        self::assertSame(503, $r->status);
        self::assertSame('unreachable', $r->data()['ml_service']);
    }

    public function testRegisterLoginMeLogout(): void
    {
        $token = $this->registerUser();

        $me = $this->call('GET', '/api/auth/me', null, $token);
        self::assertSame(200, $me->status);
        self::assertSame('analyst@example.com', $me->data()['user']['email']);

        $login = $this->call('POST', '/api/auth/login', ['email' => 'ANALYST@example.com', 'password' => 'secret123']);
        self::assertSame(200, $login->status);
        self::assertNotSame($token, $login->data()['token']);

        self::assertSame(200, $this->call('POST', '/api/auth/logout', null, $token)->status);
        self::assertSame(401, $this->call('GET', '/api/auth/me', null, $token)->status);
    }

    public function testRegistrationValidation(): void
    {
        $this->registerUser();
        $dup = $this->call('POST', '/api/auth/register', ['name' => 'X Y', 'email' => 'analyst@example.com', 'password' => 'secret123']);
        self::assertSame(409, $dup->status);

        $bad = $this->call('POST', '/api/auth/register', ['name' => 'X Y', 'email' => 'not-an-email', 'password' => 'secret123']);
        self::assertSame(422, $bad->status);

        $short = $this->call('POST', '/api/auth/register', ['name' => 'X Y', 'email' => 'a@b.co', 'password' => 'short']);
        self::assertSame(422, $short->status);
    }

    public function testWrongPasswordRejected(): void
    {
        $this->registerUser();
        $r = $this->call('POST', '/api/auth/login', ['email' => 'analyst@example.com', 'password' => 'wrong-pass']);
        self::assertSame(401, $r->status);
    }

    public function testDetectionsRequireAuth(): void
    {
        self::assertSame(401, $this->call('GET', '/api/detections')->status);
        self::assertSame(401, $this->call('POST', '/api/detections', ['features' => ['Flow Duration' => 1]])->status);
        self::assertSame(401, $this->call('GET', '/api/detections', null, 'bogus-token')->status);
    }

    public function testSingleFlowRecordLifecycle(): void
    {
        $token = $this->registerUser();

        $r = $this->call('POST', '/api/detections', [
            'features' => ['Flow Duration' => 98000, 'Bwd Packet Length Max' => 11595, 'Destination Port' => 80],
            'label' => 'DoS Hulk',
        ], $token);
        self::assertSame(201, $r->status);
        $record = $r->data();
        self::assertSame('ATTACK', $record['prediction']);
        self::assertSame('Critical', $record['risk']);
        self::assertSame('DoS Hulk', $record['label']);

        $benign = $this->call('POST', '/api/detections', ['features' => ['Bwd Packet Length Max' => 104]], $token);
        self::assertSame('BENIGN', $benign->data()['prediction']);
        self::assertSame('Custom flow', $benign->data()['label']);

        $list = $this->call('GET', '/api/detections', null, $token)->data();
        self::assertSame(2, $list['total']);
        self::assertSame($benign->data()['id'], $list['items'][0]['id']); // newest first

        $attacks = $this->call('GET', '/api/detections', null, $token, query: ['prediction' => 'attack'])->data();
        self::assertSame(1, $attacks['total']);

        $detail = $this->call('GET', '/api/detections/' . $record['id'], null, $token)->data();
        self::assertSame(11595.0, $detail['details']['features']['Bwd Packet Length Max']);

        $stats = $this->call('GET', '/api/stats', null, $token)->data();
        self::assertSame(['records' => 2, 'flows' => 2, 'attacks' => 1, 'benign' => 1, 'attack_rate' => 0.5], $stats);

        self::assertSame(200, $this->call('DELETE', '/api/detections/' . $record['id'], null, $token)->status);
        self::assertSame(404, $this->call('GET', '/api/detections/' . $record['id'], null, $token)->status);
    }

    public function testUsersCannotSeeEachOthersRecords(): void
    {
        $alice = $this->registerUser('alice@example.com');
        $bob = $this->registerUser('bob@example.com');
        $id = $this->call('POST', '/api/detections', ['features' => ['Flow Duration' => 1]], $alice)->data()['id'];

        self::assertSame(404, $this->call('GET', "/api/detections/$id", null, $bob)->status);
        self::assertSame(404, $this->call('DELETE', "/api/detections/$id", null, $bob)->status);
        self::assertSame(0, $this->call('GET', '/api/detections', null, $bob)->data()['total']);
    }

    public function testSingleFlowValidation(): void
    {
        $token = $this->registerUser();
        $cases = [
            ['features' => ['Unknown Feature' => 1]],
            ['features' => ['Flow Duration' => 'abc']],
            ['features' => []],
            ['features' => [1, 2, 3]],
            ['nothing' => true],
        ];
        foreach ($cases as $body) {
            self::assertSame(422, $this->call('POST', '/api/detections', $body, $token)->status, (string) json_encode($body));
        }
        self::assertSame(0, $this->ml->predictCalls);
    }

    public function testBatchCsvWithLabelsAndInvalidRows(): void
    {
        $token = $this->registerUser();
        $path = DetectionTest::csv(
            " Destination Port, Flow Duration, Bwd Packet Length Max,Flow Bytes/s, Label\n" .
            "80,100,5000,12.5,DDoS\n" .
            "53,30,104,9,BENIGN\n" .
            "443,10,20,inf,BENIGN\n" .
            "22,5,2000,1,BENIGN\n"
        );
        $r = $this->call('POST', '/api/detections/batch', null, $token, files: [
            'file' => ['name' => 'flows.csv', 'tmp_name' => $path, 'error' => UPLOAD_ERR_OK, 'size' => (int) filesize($path)],
        ]);
        self::assertSame(201, $r->status, $r->body);
        $record = $r->data();
        self::assertSame('batch', $record['kind']);
        self::assertSame(3, $record['flows']);
        self::assertSame(2, $record['attacks']);

        $summary = $record['details']['summary'];
        self::assertSame(4, $summary['rows']);
        self::assertSame(1, $summary['invalid_rows']);
        self::assertSame(['tn' => 1, 'fp' => 1, 'fn' => 0, 'tp' => 1], $summary['metrics']['confusion_matrix']);
        self::assertSame('ATTACK', $record['details']['results'][0]['prediction']); // attacks first
    }

    public function testBatchRejectsNonCsv(): void
    {
        $token = $this->registerUser();
        $path = DetectionTest::csv('x');
        $r = $this->call('POST', '/api/detections/batch', null, $token, files: [
            'file' => ['name' => 'evil.php', 'tmp_name' => $path, 'error' => UPLOAD_ERR_OK, 'size' => 1],
        ]);
        self::assertSame(415, $r->status);
        self::assertSame(400, $this->call('POST', '/api/detections/batch', null, $token)->status);
    }

    public function testMlOutageReturns502(): void
    {
        $token = $this->registerUser();
        $this->ml->down = true;
        $r = $this->call('POST', '/api/detections', ['features' => ['Flow Duration' => 1]], $token);
        self::assertSame(502, $r->status);
    }

    public function testCorsForAllowedOriginOnly(): void
    {
        $pre = $this->call('OPTIONS', '/api/detections', null, null, ['origin' => 'http://localhost:3000']);
        self::assertSame(204, $pre->status);
        self::assertSame('http://localhost:3000', $pre->headers['Access-Control-Allow-Origin']);
        self::assertStringContainsString('Authorization', $pre->headers['Access-Control-Allow-Headers']);

        $other = $this->call('GET', '/api/health', null, null, ['origin' => 'https://evil.example']);
        self::assertArrayNotHasKey('Access-Control-Allow-Origin', $other->headers);
    }

    public function testPublicModelRoutes(): void
    {
        self::assertSame(FakeMlClient::FEATURES, $this->call('GET', '/api/features')->data()['features']);
        self::assertSame('RandomForestClassifier', $this->call('GET', '/api/model')->data()['type']);
        self::assertArrayHasKey('demo', $this->call('GET', '/api/samples')->data());
    }

    public function testUnknownRoute(): void
    {
        self::assertSame(404, $this->call('GET', '/api/nope')->status);
        self::assertSame(405, $this->call('PUT', '/api/detections/1', null, $this->registerUser())->status);
    }
}
