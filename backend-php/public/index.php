<?php

declare(strict_types=1);

// Front controller: every request is routed here by Apache (see .htaccess).

require __DIR__ . '/../vendor/autoload.php';

use Sentinel\App;
use Sentinel\Config;
use Sentinel\Database;
use Sentinel\HttpMlClient;
use Sentinel\Request;

$config = Config::fromEnv();
$app = new App($config, new Database($config->dbPath), new HttpMlClient($config->mlServiceUrl));
$app->handle(Request::fromGlobals())->send();
