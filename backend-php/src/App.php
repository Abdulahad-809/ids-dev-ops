<?php

declare(strict_types=1);

namespace Sentinel;

/**
 * REST API router and controllers.
 *
 *   GET    /api/health                  service + ML status
 *   POST   /api/auth/register           {name, email, password} -> token
 *   POST   /api/auth/login              {email, password} -> token
 *   GET    /api/auth/me                 current user                  (auth)
 *   POST   /api/auth/logout             revoke token                  (auth)
 *   GET    /api/model                   model info from ML service
 *   GET    /api/samples                 example flows
 *   GET    /api/features                the model's 77 input feature names
 *   GET    /api/stats                   user's totals                 (auth)
 *   POST   /api/detections              {features, label} one flow    (auth)
 *   POST   /api/detections/batch        multipart "file" CSV          (auth)
 *   GET    /api/detections              list records (?page, per_page, prediction) (auth)
 *   GET    /api/detections/{id}         record details                (auth)
 *   DELETE /api/detections/{id}         delete record                 (auth)
 */
final class App
{
    private readonly AuthService $auth;
    private readonly DetectionService $detections;

    public function __construct(
        private readonly Config $config,
        private readonly Database $db,
        private readonly MlClient $ml,
    ) {
        $this->auth = new AuthService($db->pdo, $config->tokenTtlHours);
        $this->detections = new DetectionService($db->pdo, $ml, $config->mlChunkSize);
    }

    public function handle(Request $request): Response
    {
        if ($request->method === 'OPTIONS') {
            $response = new Response(204);
        } else {
            try {
                $response = $this->route($request);
            } catch (HttpException $e) {
                $response = Response::json(['error' => $e->getMessage()], $e->status);
            } catch (\Throwable $e) {
                error_log('Unhandled error: ' . $e);
                $response = Response::json(['error' => 'Internal server error.'], 500);
            }
        }
        $response->headers += $this->corsHeaders($request->header('origin'));
        return $response;
    }

    private function route(Request $r): Response
    {
        $m = $r->method;
        $p = $r->path;

        if (preg_match('#^/api/detections/(\d+)$#', $p, $match) === 1) {
            $user = $this->requireUser($r);
            return match ($m) {
                'GET' => Response::json($this->detections->get($user['id'], (int) $match[1])),
                'DELETE' => $this->deleteDetection($user['id'], (int) $match[1]),
                default => throw new HttpException(405, 'Method not allowed.'),
            };
        }

        return match ("$m $p") {
            'GET /api', 'GET /api/health' => $this->health(),
            'POST /api/auth/register' => $this->register($r),
            'POST /api/auth/login' => $this->login($r),
            'GET /api/auth/me' => Response::json(['user' => $this->requireUser($r)]),
            'POST /api/auth/logout' => $this->logout($r),
            'GET /api/model' => Response::json($this->ml->get('/model')),
            'GET /api/samples' => Response::json($this->ml->get('/samples')),
            'GET /api/features' => Response::json(['features' => $this->detections->features()]),
            'GET /api/stats' => Response::json($this->detections->stats($this->requireUser($r)['id'])),
            'POST /api/detections' => $this->analyzeFlow($r),
            'POST /api/detections/batch' => $this->analyzeBatch($r),
            'GET /api/detections' => $this->listDetections($r),
            default => throw new HttpException(404, 'Route not found.'),
        };
    }

    private function health(): Response
    {
        try {
            $ml = $this->ml->get('/health');
            $mlStatus = ($ml['status'] ?? null) === 'ok' ? 'ok' : 'degraded';
        } catch (HttpException) {
            $mlStatus = 'unreachable';
        }
        return Response::json([
            'status' => $mlStatus === 'ok' ? 'ok' : 'degraded',
            'service' => 'backend-php',
            'version' => $this->config->version,
            'php' => PHP_VERSION,
            'ml_service' => $mlStatus,
        ], $mlStatus === 'ok' ? 200 : 503);
    }

    private function register(Request $r): Response
    {
        $body = $r->json();
        return Response::json($this->auth->register(
            self::str($body, 'name'),
            self::str($body, 'email'),
            self::str($body, 'password'),
        ), 201);
    }

    private function login(Request $r): Response
    {
        $body = $r->json();
        return Response::json($this->auth->login(self::str($body, 'email'), self::str($body, 'password')));
    }

    private function logout(Request $r): Response
    {
        $this->requireUser($r);
        $this->auth->logout((string) $r->bearerToken());
        return Response::json(['status' => 'logged_out']);
    }

    private function analyzeFlow(Request $r): Response
    {
        $user = $this->requireUser($r);
        $body = $r->json();
        $features = $body['features'] ?? null;
        if (!is_array($features)) {
            throw new HttpException(422, 'Send JSON: {"features": {"Flow Duration": 45, ...}, "label": "optional"}');
        }
        return Response::json($this->detections->analyzeFlow($user['id'], $features, self::str($body, 'label')), 201);
    }

    private function analyzeBatch(Request $r): Response
    {
        $user = $this->requireUser($r);
        $file = $r->files['file'] ?? null;
        if ($file === null || $file['error'] === UPLOAD_ERR_NO_FILE) {
            throw new HttpException(400, "Attach a CSV file in the 'file' field.");
        }
        if (in_array($file['error'], [UPLOAD_ERR_INI_SIZE, UPLOAD_ERR_FORM_SIZE], true)) {
            throw new HttpException(413, 'File too large.');
        }
        if ($file['error'] !== UPLOAD_ERR_OK) {
            throw new HttpException(400, 'File upload failed.');
        }
        if (!str_ends_with(strtolower($file['name']), '.csv')) {
            throw new HttpException(415, 'Only .csv files are supported.');
        }
        return Response::json(
            $this->detections->analyzeCsv($user['id'], $file['tmp_name'], basename($file['name'])),
            201,
        );
    }

    private function listDetections(Request $r): Response
    {
        $user = $this->requireUser($r);
        return Response::json($this->detections->list(
            $user['id'],
            (int) ($r->query['page'] ?? 1),
            (int) ($r->query['per_page'] ?? 20),
            $r->query['prediction'] ?? null,
        ));
    }

    private function deleteDetection(int $userId, int $id): Response
    {
        $this->detections->delete($userId, $id);
        return Response::json(['status' => 'deleted', 'id' => $id]);
    }

    /**
     * @return array{id: int, name: string, email: string}
     */
    private function requireUser(Request $r): array
    {
        $user = $this->auth->userForToken($r->bearerToken());
        if ($user === null) {
            throw new HttpException(401, 'Sign in required.');
        }
        return $user;
    }

    /**
     * @return array<string, string>
     */
    private function corsHeaders(?string $origin): array
    {
        $allowed = $this->config->corsOrigins;
        if (in_array('*', $allowed, true)) {
            $allowOrigin = '*';
        } elseif ($origin !== null && in_array($origin, $allowed, true)) {
            $allowOrigin = $origin;
        } else {
            return ['Vary' => 'Origin'];
        }
        return [
            'Access-Control-Allow-Origin' => $allowOrigin,
            'Access-Control-Allow-Methods' => 'GET, POST, DELETE, OPTIONS',
            'Access-Control-Allow-Headers' => 'Content-Type, Authorization',
            'Access-Control-Max-Age' => '600',
            'Vary' => 'Origin',
        ];
    }

    /**
     * @param array<string, mixed> $body
     */
    private static function str(array $body, string $key): string
    {
        $value = $body[$key] ?? '';
        return is_scalar($value) ? (string) $value : '';
    }
}
