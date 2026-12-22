<?php

namespace Axvi\Wiretap\Drivers;

use Axvi\Wiretap\Contracts\DriverInterface;
use Illuminate\Support\Facades\Redis;

/**
 * Appends each payload to the end of a Redis list (RPUSH); a reader takes them from the front
 * (LPOP/BLPOP), oldest first. The list keeps at most `max_length` payloads: past that the oldest
 * are dropped, so the app's Redis doesn't fill up while no one reads it.
 */
class RedisDriver implements DriverInterface
{
    public function __construct(
        protected string $connection = 'default',
        protected string $queue = 'wiretap:events',
        protected int $maxLength = 10000,
    ) {}

    public function send(string $payload): void
    {
        try {
            $compressed = gzencode($payload, 6);
            $redis = Redis::connection($this->connection);
            $client = $redis->client();

            if ($client instanceof \Redis || $client instanceof \RedisCluster) {
                $this->pushPhpRedis($client, $compressed);
            } elseif ($client instanceof \Predis\ClientInterface) {
                // Raw commands skip Predis' key prefix.
                $length = (int) $client->executeRaw(['RPUSH', $this->queue, $compressed]);
                if ($length > $this->maxLength) {
                    $client->executeRaw(['LTRIM', $this->queue, (string) -$this->maxLength, '-1']);
                }
            } else {
                $length = (int) $redis->rpush($this->queue, $compressed);
                if ($length > $this->maxLength) {
                    $redis->ltrim($this->queue, -$this->maxLength, -1);
                }
            }
        } catch (\Throwable) {
            // never break the app
        }
    }

    /**
     * Pushes without the app's key prefix, serializer or compression, and puts them back after,
     * even when the push fails.
     */
    protected function pushPhpRedis(\Redis|\RedisCluster $client, string $payload): void
    {
        $options = [\Redis::OPT_PREFIX => ''];
        if (defined('Redis::OPT_SERIALIZER')) {
            $options[\Redis::OPT_SERIALIZER] = \Redis::SERIALIZER_NONE;
        }
        if (defined('Redis::OPT_COMPRESSION')) {
            $options[\Redis::OPT_COMPRESSION] = \Redis::COMPRESSION_NONE;
        }

        $saved = [];
        foreach ($options as $option => $value) {
            $saved[$option] = $client->getOption($option);
        }
        $saved[\Redis::OPT_PREFIX] = $saved[\Redis::OPT_PREFIX] ?: '';

        try {
            foreach ($options as $option => $value) {
                $client->setOption($option, $value);
            }
            $length = (int) $client->rPush($this->queue, $payload);
            if ($length > $this->maxLength) {
                $client->lTrim($this->queue, -$this->maxLength, -1);
            }
        } finally {
            foreach ($saved as $option => $value) {
                $client->setOption($option, $value);
            }
        }
    }
}
