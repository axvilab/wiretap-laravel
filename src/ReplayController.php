<?php

namespace Axvi\Wiretap;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Artisan;

/**
 * Retries a failed job for the Wiretap server, through Laravel's own queue:retry. It takes only
 * the id of the failed job: the payload comes from the app's failed jobs, never from the caller.
 */
class ReplayController extends Controller
{
    public function retryJob(Request $request): JsonResponse
    {
        if (! static::allowed()) {
            return response()->json(['error' => 'replay is off'], 403);
        }

        $secret = (string) config('wiretap.replay.secret', '');
        if ($secret === '') {
            return response()->json(['error' => 'replay secret not configured'], 403);
        }
        if (! hash_equals($secret, (string) $request->header('X-Wiretap-Secret', ''))) {
            return response()->json(['error' => 'invalid secret'], 403);
        }

        $id = $request->input('id', $request->input('uuid'));
        if (! is_string($id) && ! is_int($id)) {
            return response()->json(['error' => 'id is required'], 400);
        }
        $id = (string) $id;
        // One failed job: its numeric id or its uuid, never `all` or options.
        if (! preg_match('/^(\d{1,20}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$/', $id)) {
            return response()->json(['error' => 'id is not the id or uuid of a failed job'], 400);
        }

        try {
            $exitCode = Artisan::call('queue:retry', ['id' => [$id]]);

            return response()->json([
                'success' => $exitCode === 0,
                'output' => trim(Artisan::output()),
            ]);
        } catch (\Throwable $e) {
            return response()->json(['success' => false, 'error' => $e->getMessage()], 500);
        }
    }

    /**
     * Retrying is allowed in the local environment, or anywhere WIRETAP_REPLAY_ENABLED=true says
     * so; WIRETAP_REPLAY_ENABLED=false turns it off everywhere.
     */
    public static function allowed(): bool
    {
        $enabled = config('wiretap.replay.enabled');
        if (is_bool($enabled)) {
            return $enabled;
        }

        return app()->environment('local');
    }
}
