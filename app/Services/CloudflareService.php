<?php

namespace App\Services;

use App\Models\Project;
use Carbon\CarbonInterface;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\RequestException;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Throwable;

class CloudflareService
{
    /**
     * Firewall actions counted as a mitigation (block or challenge).
     */
    public const MITIGATION_ACTIONS = ['block', 'challenge', 'jschallenge', 'managed_challenge'];

    /**
     * Challenges the security level itself issues, e.g. to every visitor while Under Attack Mode is on.
     */
    public const SECURITY_LEVEL_CHALLENGES = ['challenge', 'jschallenge', 'managed_challenge'];

    /**
     * Seconds a security level read may take before it is given up.
     */
    public const SECURITY_LEVEL_TIMEOUT = 10;

    /**
     * Times a security level read is attempted when Cloudflare times out or fails with a 5xx.
     */
    public const SECURITY_LEVEL_ATTEMPTS = 2;

    /**
     * Times a GraphQL query is attempted when Cloudflare times out or fails with a 5xx.
     */
    public const GRAPHQL_ATTEMPTS = 2;

    /**
     * Minutes GraphQL queries are held back after Cloudflare reports the rate limit budget depleted.
     */
    public const GRAPHQL_RATE_LIMIT_PAUSE_MINUTES = 5;

    /**
     * Cache statuses of requests Cloudflare forwarded to the origin, whose response time tells how the origin copes.
     */
    public const ORIGIN_CACHE_STATUSES = ['dynamic', 'miss', 'bypass', 'expired'];

    /**
     * The error message of the last failed attack mode toggle, security level read or GraphQL query.
     */
    protected ?string $lastError = null;

    public function lastError(): ?string
    {
        return $this->lastError;
    }

    public function isConfigured(Project $project): bool
    {
        $settings = $project->settings['cloudflare'] ?? [];

        return ! empty($settings['api_token']) && ! empty($settings['zone_id']);
    }

    /**
     * Get the connection status without exposing the API token.
     *
     * @return array{connected: bool, zone_id: string|null, token_hint: string|null, connected_at: string|null}
     */
    public function connectionSummary(Project $project): array
    {
        if (! $this->isConfigured($project)) {
            return [
                'connected' => false,
                'zone_id' => null,
                'token_hint' => null,
                'connected_at' => null,
            ];
        }

        $settings = $project->settings['cloudflare'];

        return [
            'connected' => true,
            'zone_id' => $settings['zone_id'],
            'token_hint' => substr($settings['api_token'], -4),
            'connected_at' => $settings['connected_at'] ?? null,
        ];
    }

    public function checkHealth(Project $project): bool
    {
        if (! $this->isConfigured($project)) {
            return false;
        }

        $settings = $project->settings['cloudflare'];

        return $this->verifyConnection($settings['api_token'], $settings['zone_id']);
    }

    /**
     * Verify Cloudflare connection.
     */
    public function verifyConnection(string $token, string $zoneId): bool
    {
        try {
            $response = Http::withToken($token)
                ->get("https://api.cloudflare.com/client/v4/zones/$zoneId");

            return $response->successful();
        } catch (\Exception $e) {
            Log::error('Cloudflare Verification Failed: '.$e->getMessage());

            return false;
        }
    }

    /**
     * Get traffic analytics from Cloudflare.
     */
    public function getTrafficAnalytics(Project $project, string $period = '24h'): array
    {
        $settings = $project->settings['cloudflare'] ?? [];
        $token = $settings['api_token'] ?? null;
        $zoneId = $settings['zone_id'] ?? null;

        if (! $token || ! $zoneId) {
            return ['data' => ['viewer' => ['zones' => []]]];
        }

        try {
            $response = Http::withToken($token)
                ->post('https://api.cloudflare.com/client/v4/graphql', [
                    'query' => $this->getAnalyticsQuery($zoneId, $period),
                ]);

            if ($response->successful()) {
                $json = $response->json();

                if (isset($json['errors']) && ! empty($json['errors'])) {
                    Log::error('Cloudflare GraphQL Errors: '.json_encode($json['errors']));
                }

                return $json;
            } else {
                Log::error('Cloudflare API HTTP Error: '.$response->status().' - '.$response->body());
            }
        } catch (\Exception $e) {
            Log::error('Cloudflare API Exception: '.$e->getMessage());
        }

        return ['data' => ['viewer' => ['zones' => []]]];
    }

    /**
     * Update Firewall rules on Cloudflare.
     */
    public function updateFirewallRule(Project $project, string $ruleId, array $data): bool
    {
        $settings = $project->settings['cloudflare'] ?? [];
        $token = $settings['api_token'] ?? null;
        $zoneId = $settings['zone_id'] ?? null;

        if (! $token || ! $zoneId) {
            return false;
        }

        try {
            $response = Http::withToken($token)
                ->patch("https://api.cloudflare.com/client/v4/zones/$zoneId/firewall/rules/$ruleId", $data);

            return $response->successful();
        } catch (\Exception $e) {
            Log::error('Cloudflare Rule Update Error: '.$e->getMessage());

            return false;
        }
    }

    /**
     * Create an IP Access Rule (Block/Whitelist)
     */
    public function createIpAccessRule(Project $project, string $ip, string $action = 'block', string $note = ''): array|bool
    {
        $settings = $project->settings['cloudflare'] ?? [];
        $token = $settings['api_token'] ?? null;
        $zoneId = $settings['zone_id'] ?? null;

        if (! $token || ! $zoneId) {
            return false;
        }

        try {
            $response = Http::withToken($token)
                ->post("https://api.cloudflare.com/client/v4/zones/$zoneId/firewall/access_rules/rules", [
                    'mode' => $action,
                    'configuration' => [
                        'target' => 'ip',
                        'value' => $ip,
                    ],
                    'notes' => $note,
                ]);

            if ($response->successful()) {
                return $response->json()['result'];
            }

            Log::error('Cloudflare IP Rule Create Error: '.$response->body());

            return false;
        } catch (\Exception $e) {
            Log::error('Cloudflare IP Rule Exception: '.$e->getMessage());

            return false;
        }
    }

    /**
     * Delete an IP Access Rule
     */
    public function deleteIpAccessRule(Project $project, string $ruleId): bool
    {
        $settings = $project->settings['cloudflare'] ?? [];
        $token = $settings['api_token'] ?? null;
        $zoneId = $settings['zone_id'] ?? null;

        if (! $token || ! $zoneId) {
            return false;
        }

        try {
            $response = Http::withToken($token)
                ->delete("https://api.cloudflare.com/client/v4/zones/$zoneId/firewall/access_rules/rules/$ruleId");

            return $response->successful();
        } catch (\Exception $e) {
            Log::error('Cloudflare IP Rule Delete Error: '.$e->getMessage());

            return false;
        }
    }

    /**
     * Update Zone Settings (Bot Management, etc.)
     */
    public function updateZoneSetting(Project $project, string $setting, $value): bool
    {
        $settings = $project->settings['cloudflare'] ?? [];
        $token = $settings['api_token'] ?? null;
        $zoneId = $settings['zone_id'] ?? null;

        if (! $token || ! $zoneId) {
            return false;
        }

        $endpoint = match ($setting) {
            'hotlink_protection' => "https://api.cloudflare.com/client/v4/zones/$zoneId/settings/hotlink_protection",
            'security_level' => "https://api.cloudflare.com/client/v4/zones/$zoneId/settings/security_level",
            'browser_check' => "https://api.cloudflare.com/client/v4/zones/$zoneId/settings/browser_check",
            default => null
        };

        if (! $endpoint) {
            return false;
        }

        try {
            $data = match ($setting) {
                'hotlink_protection' => ['value' => $value ? 'on' : 'off'],
                'security_level' => ['value' => $value],
                'browser_check' => ['value' => $value ? 'on' : 'off'],
                default => []
            };

            $response = Http::withToken($token)->patch($endpoint, $data);

            if (! $response->successful()) {
                $error = $response->json();
                $msg = $error['errors'][0]['message'] ?? 'Unknown Error';
                $code = $error['errors'][0]['code'] ?? 0;

                if ($code == 10405 || $code == 9109 || $code == 10000 || $code == 1006) {
                    Log::warning("Cloudflare Permission/Plan Issue ($setting): $msg (Code: $code). This feature may not be available on your plan.");
                } else {
                    Log::error("Cloudflare Setting Update Failed ($setting): ".$response->body());
                }
            }

            return $response->successful();
        } catch (\Exception $e) {
            Log::error("Cloudflare Setting Update Error ($setting): ".$e->getMessage());

            return false;
        }
    }

    /**
     * Get the zone's current security level, or null when it cannot be read.
     *
     * Timeouts and 5xx responses are retried; the cause of a final failure
     * is kept in lastError().
     */
    public function getSecurityLevel(Project $project): ?string
    {
        $this->lastError = null;

        if (! $this->isConfigured($project)) {
            $this->lastError = 'Cloudflare is not connected.';

            return null;
        }

        $settings = $project->settings['cloudflare'];

        try {
            $response = Http::withToken($settings['api_token'])
                ->timeout(self::SECURITY_LEVEL_TIMEOUT)
                ->retry(self::SECURITY_LEVEL_ATTEMPTS, 1000, fn (Throwable $e) => $e instanceof ConnectionException
                    || ($e instanceof RequestException && $e->response->serverError()), throw: false)
                ->get("https://api.cloudflare.com/client/v4/zones/{$settings['zone_id']}/settings/security_level");
        } catch (\Exception $e) {
            Log::error('Cloudflare Security Level Fetch Error: '.$e->getMessage());
            $this->lastError = $this->securityLevelExceptionError($e);

            return null;
        }

        $level = $response->successful() ? $response->json('result.value') : null;

        if (! is_string($level)) {
            Log::error('Cloudflare Security Level Fetch Failed: '.$response->status().' - '.$response->body());
            $this->lastError = $this->securityLevelResponseError($response);

            return null;
        }

        return $level;
    }

    /**
     * Why a security level read got no response. Durations are left out so a
     * persistent outage repeats the same message and is audited once.
     */
    protected function securityLevelExceptionError(\Exception $e): string
    {
        if (! preg_match('/cURL error (\d+)/', $e->getMessage(), $matches)) {
            return 'Cloudflare API request failed: '.Str::limit($e->getMessage(), 150);
        }

        return $matches[1] === '28'
            ? 'Cloudflare API did not respond within '.self::SECURITY_LEVEL_TIMEOUT.' seconds ('.self::SECURITY_LEVEL_ATTEMPTS.' attempts).'
            : "Could not connect to the Cloudflare API (cURL error {$matches[1]}, ".self::SECURITY_LEVEL_ATTEMPTS.' attempts).';
    }

    /**
     * Why Cloudflare rejected a security level read, with its own error code.
     */
    protected function securityLevelResponseError(Response $response): string
    {
        if ($response->successful()) {
            return 'Cloudflare API response did not include a security level.';
        }

        $error = $response->json('errors.0.message');
        $code = $response->json('errors.0.code');

        $message = "Cloudflare API returned HTTP {$response->status()}"
            .(is_string($error) ? ': '.Str::limit($error, 100) : '')
            .($code !== null ? " (code {$code})" : '').'.';

        return in_array($response->status(), [401, 403], true)
            ? $message.' Check the zone ID and that the API token has the Zone Settings: Read permission.'
            : $message;
    }

    /**
     * Toggle Under Attack Mode.
     */
    public function toggleAttackMode(Project $project, bool $enabled): bool
    {
        $settings = $project->settings['cloudflare'] ?? [];
        $token = $settings['api_token'] ?? null;
        $zoneId = $settings['zone_id'] ?? null;
        $this->lastError = null;

        if (! $token || ! $zoneId) {
            $this->lastError = 'Cloudflare is not connected.';

            return false;
        }

        try {
            $response = Http::withToken($token)
                ->patch("https://api.cloudflare.com/client/v4/zones/$zoneId/settings/security_level", [
                    'value' => $enabled ? 'under_attack' : 'high',
                ]);

            if (! $response->successful()) {
                $error = $response->json();
                $msg = $error['errors'][0]['message'] ?? 'Unauthorized/Unknown Error';
                Log::error('Cloudflare Attack Mode Toggle Failed: '.$response->body());
                $this->lastError = "Cloudflare Error: $msg. Please ensure your API Token has 'Zone.Settings: Edit' permission.";
                session()->flash('cloudflare_error', $this->lastError);
            }

            return $response->successful();
        } catch (\Exception $e) {
            Log::error('Cloudflare Attack Mode Error: '.$e->getMessage());
            $this->lastError = 'Cloudflare Error: '.$e->getMessage();

            return false;
        }
    }

    /**
     * Get Firewall Events using GraphQL.
     */
    public function getFirewallEvents(Project $project): array
    {
        $settings = $project->settings['cloudflare'] ?? [];
        $token = $settings['api_token'] ?? null;
        $zoneId = $settings['zone_id'] ?? null;

        if (! $token || ! $zoneId) {
            return [];
        }

        $yesterday = now()->subHours(23)->toIso8601String();
        $query = <<<'GQL'
        query ($zoneTag: string, $datetime_gt: string) {
          viewer {
            zones(filter: { zoneTag: $zoneTag }) {
              firewallEventsAdaptive(
                limit: 100
                filter: { datetime_gt: $datetime_gt }
                orderBy: [datetime_DESC]
              ) {
                action
                clientAsn
                clientCountryName
                clientIP
                clientRequestHTTPHost
                clientRequestHTTPMethodName
                clientRequestHTTPProtocol
                clientRequestPath
                clientRequestQuery
                datetime
                edgeResponseStatus
                kind
                originResponseStatus
                rayName
                ruleId
                source
                userAgent
              }
            }
          }
        }
GQL;

        try {
            $response = Http::withToken($token)
                ->post('https://api.cloudflare.com/client/v4/graphql', [
                    'query' => $query,
                    'variables' => [
                        'zoneTag' => $zoneId,
                        'datetime_gt' => $yesterday,
                    ],
                ]);

            if ($response->successful()) {
                $data = $response->json();

                if (isset($data['errors']) && ! empty($data['errors'])) {
                    Log::error('Cloudflare GraphQL Errors: '.json_encode($data['errors']));

                    return [];
                }

                return $data['data']['viewer']['zones'][0]['firewallEventsAdaptive'] ?? [];
            }

            Log::error('Cloudflare GraphQL Request Failed: '.$response->body());

            return [];
        } catch (\Exception $e) {
            Log::error('Cloudflare GraphQL Exception: '.$e->getMessage());

            return [];
        }
    }

    /**
     * Per-minute edge requests, mitigated requests and block/challenge firewall events.
     *
     * Adaptive group counts are already adjusted for Cloudflare's sampling.
     * Challenges issued by the security level itself (Under Attack Mode) are
     * left out of the requests and counted on their own, so an active mode
     * neither keeps its own traffic high nor hides an attack that goes on.
     * Returns null when the data cannot be read, so callers can tell an
     * outage apart from a quiet zone.
     *
     * Zones without access to firewallEventsAdaptiveGroups (Free plan) fall
     * back to raw firewallEventsAdaptive events, weighted by their sample
     * interval. That dataset returns at most 10000 events, newest first.
     * Zones without access to the origin response time are read without it.
     *
     * Failed requests are those the origin left without a response: the
     * visitor gave up waiting (499) or the edge answered with a 5xx. The
     * origin latency is the 95th percentile response time, in milliseconds,
     * of the requests forwarded to the origin.
     *
     * @return array{requests: array<string, int>, mitigated: array<string, int>, challenged: array<string, int>, failed: array<string, int>, latency: array<string, int>, firewall: array<string, array{count: int, ips: array<int, string>}>}|null
     */
    public function getMinuteTraffic(Project $project, CarbonInterface $since, CarbonInterface $until): ?array
    {
        $variables = $this->minuteVariables($since, $until);
        $zoneId = $project->settings['cloudflare']['zone_id'] ?? '';
        $groupsUnavailableKey = "cloudflare_firewall_groups_unavailable_{$zoneId}";
        $latencyUnavailableKey = "cloudflare_origin_latency_unavailable_{$zoneId}";
        $grouped = ! Cache::has($groupsUnavailableKey);
        $latency = ! Cache::has($latencyUnavailableKey);

        // Each denied dataset is dropped once, so at most three queries are sent
        do {
            $response = $this->graphqlRequest($project, $this->minuteTrafficQuery($grouped, $latency), $variables);
            $retry = false;

            if ($grouped && $this->deniesAccess($response, 'firewall')) {
                Cache::put($groupsUnavailableKey, true, now()->addDay());
                $grouped = false;
                $retry = true;
            }

            if ($latency && $this->deniesAccess($response, 'latency')) {
                Cache::put($latencyUnavailableKey, true, now()->addDay());
                $latency = false;
                $retry = true;
            }
        } while ($retry);

        $zone = $this->zoneFromResponse($project, $response);

        if ($zone === null) {
            return null;
        }

        $events = collect($zone['firewall'] ?? [])->map(fn (array $row) => $grouped
            ? [
                'datetime' => $row['dimensions']['datetimeMinute'],
                'ip' => (string) ($row['dimensions']['clientIP'] ?? ''),
                'count' => (int) $row['count'],
            ]
            : [
                'datetime' => $row['datetime'],
                'ip' => (string) ($row['clientIP'] ?? ''),
                'count' => max(1, (int) ($row['sampleInterval'] ?? 1)),
            ]);

        return $this->minuteRequests($zone) + [
            'failed' => $this->minuteCounts($zone['failed'] ?? []),
            'latency' => $this->minuteLatency($zone['latency'] ?? []),
            'firewall' => $this->firewallBuckets($events->all()),
        ];
    }

    /**
     * Edge requests, failed requests, origin latency and firewall events, the latter either as adaptive groups or as raw events.
     */
    protected function minuteTrafficQuery(bool $grouped, bool $latency = true): string
    {
        $originCacheStatuses = json_encode(self::ORIGIN_CACHE_STATUSES);
        $latencyGroups = $latency
            ? <<<GQL
              latency: httpRequestsAdaptiveGroups(
                limit: 1000
                filter: { datetime_geq: \$since, datetime_lt: \$until, cacheStatus_in: {$originCacheStatuses} }
                orderBy: [datetimeMinute_ASC]
              ) {
                quantiles { originResponseDurationMsP95 }
                dimensions { datetimeMinute }
              }
        GQL
            : '';

        $firewall = $grouped
            ? <<<'GQL'
              firewall: firewallEventsAdaptiveGroups(
                limit: 10000
                filter: { datetime_geq: $since, datetime_lt: $until, action_in: $actions, source_neq: "securitylevel" }
                orderBy: [datetimeMinute_ASC]
              ) {
                count
                dimensions { datetimeMinute clientIP }
              }
GQL
            : <<<'GQL'
              firewall: firewallEventsAdaptive(
                limit: 10000
                filter: { datetime_geq: $since, datetime_lt: $until, action_in: $actions, source_neq: "securitylevel" }
                orderBy: [datetime_DESC]
              ) {
                datetime
                clientIP
                sampleInterval
              }
GQL;

        return <<<GQL
        query (\$zoneTag: string, \$since: Time, \$until: Time, \$actions: [string!], \$challenges: [string!]) {
          viewer {
            zones(filter: { zoneTag: \$zoneTag }) {
        {$this->requestGroups(1000)}
              failed: httpRequestsAdaptiveGroups(
                limit: 1000
                filter: { datetime_geq: \$since, datetime_lt: \$until, AND: [{ OR: [{ securitySource_neq: "securitylevel" }, { securityAction_notin: \$challenges }] }, { OR: [{ edgeResponseStatus: 499 }, { edgeResponseStatus_geq: 500 }] }] }
                orderBy: [datetimeMinute_ASC]
              ) {
                count
                dimensions { datetimeMinute }
              }
        {$latencyGroups}
        {$firewall}
            }
          }
        }
        GQL;
    }

    /**
     * Requests per minute, those of them mitigated by the zone's own rules,
     * and the challenges issued by the security level.
     *
     * Requests and mitigations leave out the security level's challenges:
     * Under Attack Mode challenges every visitor without clearance, and bots
     * that keep retrying the challenge would otherwise hold the request rate
     * of an active mode high. Those challenges are counted on their own, as
     * the traffic that keeps hitting the zone while the mode is active.
     */
    protected function requestGroups(int $limit): string
    {
        return <<<GQL
              requests: httpRequestsAdaptiveGroups(
                limit: {$limit}
                filter: { datetime_geq: \$since, datetime_lt: \$until, OR: [{ securitySource_neq: "securitylevel" }, { securityAction_notin: \$challenges }] }
                orderBy: [datetimeMinute_ASC]
              ) {
                count
                dimensions { datetimeMinute }
              }
              mitigated: httpRequestsAdaptiveGroups(
                limit: {$limit}
                filter: { datetime_geq: \$since, datetime_lt: \$until, securityAction_in: \$actions, securitySource_neq: "securitylevel" }
                orderBy: [datetimeMinute_ASC]
              ) {
                count
                dimensions { datetimeMinute }
              }
              challenged: httpRequestsAdaptiveGroups(
                limit: {$limit}
                filter: { datetime_geq: \$since, datetime_lt: \$until, securitySource: "securitylevel", securityAction_in: \$challenges }
                orderBy: [datetimeMinute_ASC]
              ) {
                count
                dimensions { datetimeMinute }
              }
        GQL;
    }

    /**
     * @return array{since: string, until: string, actions: array<int, string>, challenges: array<int, string>}
     */
    protected function minuteVariables(CarbonInterface $since, CarbonInterface $until): array
    {
        return [
            'since' => $since->copy()->utc()->toIso8601ZuluString(),
            'until' => $until->copy()->utc()->toIso8601ZuluString(),
            'actions' => self::MITIGATION_ACTIONS,
            'challenges' => self::SECURITY_LEVEL_CHALLENGES,
        ];
    }

    /**
     * Whether Cloudflare refused the given aliased dataset of a query for this zone's plan.
     */
    protected function deniesAccess(?Response $response, string $alias): bool
    {
        return collect($response?->json('errors') ?? [])->contains(
            fn (array $error) => ($error['extensions']['code'] ?? null) === 'authz'
                && in_array($alias, $error['path'] ?? [], true)
        );
    }

    /**
     * @param  array<string, mixed>  $zone
     * @return array{requests: array<string, int>, mitigated: array<string, int>, challenged: array<string, int>}
     */
    protected function minuteRequests(array $zone): array
    {
        return [
            'requests' => $this->minuteCounts($zone['requests'] ?? []),
            'mitigated' => $this->minuteCounts($zone['mitigated'] ?? []),
            'challenged' => $this->minuteCounts($zone['challenged'] ?? []),
        ];
    }

    /**
     * The 95th percentile origin response time per minute, in milliseconds.
     *
     * @param  array<int, array{quantiles: array{originResponseDurationMsP95: int|float|null}, dimensions: array{datetimeMinute: string}}>  $groups
     * @return array<string, int>
     */
    protected function minuteLatency(array $groups): array
    {
        $latency = [];
        foreach ($groups as $group) {
            $latency[$this->minuteKey($group['dimensions']['datetimeMinute'])] = (int) round((float) ($group['quantiles']['originResponseDurationMsP95'] ?? 0));
        }

        return $latency;
    }

    /**
     * @param  array<int, array{count: int, dimensions: array{datetimeMinute: string}}>  $groups
     * @return array<string, int>
     */
    protected function minuteCounts(array $groups): array
    {
        $counts = [];
        foreach ($groups as $group) {
            $minute = $this->minuteKey($group['dimensions']['datetimeMinute']);
            $counts[$minute] = ($counts[$minute] ?? 0) + (int) $group['count'];
        }

        return $counts;
    }

    /**
     * @param  array<int, array{datetime: string, ip: string, count: int}>  $events
     * @return array<string, array{count: int, ips: array<int, string>}>
     */
    protected function firewallBuckets(array $events): array
    {
        $firewall = [];
        foreach ($events as $event) {
            $minute = $this->minuteKey($event['datetime']);
            $firewall[$minute] ??= ['count' => 0, 'ips' => []];
            $firewall[$minute]['count'] += $event['count'];
            $firewall[$minute]['ips'][] = $event['ip'];
        }

        foreach ($firewall as $minute => $bucket) {
            $firewall[$minute]['ips'] = array_values(array_unique($bucket['ips']));
        }

        return $firewall;
    }

    /**
     * Per-minute edge, mitigated and security level challenged request counts, used to build the traffic baseline.
     *
     * @return array{requests: array<string, int>, mitigated: array<string, int>, challenged: array<string, int>}|null
     */
    public function getMinuteRequests(Project $project, CarbonInterface $since, CarbonInterface $until): ?array
    {
        $query = <<<GQL
        query (\$zoneTag: string, \$since: Time, \$until: Time, \$actions: [string!], \$challenges: [string!]) {
          viewer {
            zones(filter: { zoneTag: \$zoneTag }) {
        {$this->requestGroups(1500)}
            }
          }
        }
        GQL;

        $zone = $this->graphql($project, $query, $this->minuteVariables($since, $until));

        return $zone === null ? null : $this->minuteRequests($zone);
    }

    /**
     * Run a zone-scoped GraphQL query and return the zone node, or null on failure.
     *
     * @param  array<string, mixed>  $variables
     * @return array<string, mixed>|null
     */
    protected function graphql(Project $project, string $query, array $variables): ?array
    {
        return $this->zoneFromResponse($project, $this->graphqlRequest($project, $query, $variables));
    }

    /**
     * Send a zone-scoped GraphQL query, or return null when it cannot be sent.
     *
     * Timeouts and 5xx responses are retried. While Cloudflare's rate limit
     * budget is depleted no query is sent, so the budget can recover.
     *
     * @param  array<string, mixed>  $variables
     */
    protected function graphqlRequest(Project $project, string $query, array $variables): ?Response
    {
        $this->lastError = null;

        if (! $this->isConfigured($project)) {
            $this->lastError = 'Cloudflare is not connected.';

            return null;
        }

        $settings = $project->settings['cloudflare'];

        if (Cache::has($this->graphqlPauseKey($settings['api_token']))) {
            $this->lastError = $this->graphqlRateLimitError();

            return null;
        }

        try {
            return Http::withToken($settings['api_token'])
                ->retry(self::GRAPHQL_ATTEMPTS, 1000, fn (Throwable $e) => $e instanceof ConnectionException
                    || ($e instanceof RequestException && $e->response->serverError()), throw: false)
                ->post('https://api.cloudflare.com/client/v4/graphql', [
                    'query' => $query,
                    'variables' => ['zoneTag' => $settings['zone_id']] + $variables,
                ]);
        } catch (\Exception $e) {
            Log::error('Cloudflare GraphQL Exception: '.$e->getMessage());
            $this->lastError = 'Cloudflare analytics request failed: '.Str::limit($e->getMessage(), 150);

            return null;
        }
    }

    /**
     * The zone node of a GraphQL response, or null when the request failed.
     *
     * A depleted rate limit budget pauses further queries with the same token.
     *
     * @return array<string, mixed>|null
     */
    protected function zoneFromResponse(Project $project, ?Response $response): ?array
    {
        if ($response === null) {
            return null;
        }

        if ($response->successful() && empty($response->json('errors'))) {
            return $response->json('data.viewer.zones.0') ?? [];
        }

        Log::error('Cloudflare GraphQL Request Failed: '.$response->status().' - '.$response->body());

        $isRateLimited = $response->status() === 429
            || collect($response->json('errors') ?? [])->contains(fn (array $error) => ($error['extensions']['code'] ?? null) === 'budget');

        if ($isRateLimited) {
            Cache::put($this->graphqlPauseKey($project->settings['cloudflare']['api_token']), true, now()->addMinutes(self::GRAPHQL_RATE_LIMIT_PAUSE_MINUTES));
            $this->lastError = $this->graphqlRateLimitError();

            return null;
        }

        $error = $response->json('errors.0.message');
        $this->lastError = "Cloudflare analytics returned HTTP {$response->status()}".(is_string($error) ? ': '.Str::limit($error, 100) : '').'.';

        return null;
    }

    protected function graphqlPauseKey(string $token): string
    {
        return 'cloudflare_graphql_paused_'.md5($token);
    }

    protected function graphqlRateLimitError(): string
    {
        return 'Cloudflare analytics rate limit reached, queries paused for '.self::GRAPHQL_RATE_LIMIT_PAUSE_MINUTES.' minutes.';
    }

    /**
     * Normalise a Cloudflare minute timestamp to an app-timezone minute key.
     */
    public function minuteKey(string $datetime): string
    {
        return Carbon::parse($datetime)->setTimezone(config('app.timezone'))->format('Y-m-d H:i');
    }

    protected function getAnalyticsQuery(string $zoneId, string $period): string
    {
        $date = match ($period) {
            '24h' => now()->subDay()->format('Y-m-d'),
            '7d' => now()->subDays(7)->format('Y-m-d'),
            '30d' => now()->subDays(30)->format('Y-m-d'),
            default => now()->subDay()->format('Y-m-d')
        };

        $datetime = match ($period) {
            '24h' => now()->subDay()->toIso8601String(),
            '7d' => now()->subDays(7)->toIso8601String(),
            '30d' => now()->subDays(30)->toIso8601String(),
            default => now()->subDay()->toIso8601String()
        };

        return <<<GQL
        {
          viewer {
            zones(filter: {zoneTag: "$zoneId"}) {
              # General Traffic
              httpRequests1dGroups(limit: 30, filter: {date_gt: "$date"}) {
                sum {
                  requests
                  pageViews
                  threats
                }
                dimensions {
                  date
                }
              }
            }
          }
        }
        GQL;
    }
}
