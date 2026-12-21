<?php

declare(strict_types=1);

namespace Sentinel;

/**
 * An error that maps directly onto an HTTP status and a JSON {"error": ...} body.
 */
class HttpException extends \RuntimeException
{
    public function __construct(public readonly int $status, string $message)
    {
        parent::__construct($message);
    }
}
