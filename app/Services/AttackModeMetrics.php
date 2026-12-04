<?php

namespace App\Services;

use App\Models\Project;
use App\Models\Record;
use App\Models\RecordRollup;
use Carbon\CarbonInterface;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Collects the per-minute signals Auto Attack Mode decides on.
 *
 * Request volume comes from Cloudflare's edge analytics, which are complete
 * regardless of the Laraowl client's sampling. Laraowl telemetry is only used
 * for ratios and relative values (5xx share, unique IPs against their own
 * baseline) and for WAF events, which sampling does not distort in a way that
 * matters for the thresholds.
 *
 * The threat ratio and firewall spikes only count what Cloudflare mitigated
 * beyond the zone's usual volume, so rules that block bots or countries around
 * the clock do not read as an attack.
 *
 * The origin failure rate and latency are also read at the edge: an
 * overloaded origin slows down and then stops answering before its requests
 * ever reach Laraowl telemetry.
 *
 * Challenges issued by Under Attack Mode itself are counted on their own and
 * set against the zone's usual edge traffic, which tells whether an attack is
 * still hitting the zone while the mode keeps it away from the origin.
 */
class AttackModeMetrics
{
    /**
     * Hours of history used to build a baseline.
     */
    public const BASELINE_HOURS = 24;

    /**
     * Most recent minutes left out of the baseline so an ongoing attack does not inflate it.
     */
    public const BASELINE_EXCLUDED_MINUTES = 15;

    /**
     * Minutes of history needed before a baseline is trusted.
     */
    public const MIN_BASELINE_MINUTES = 60;

    /**
     * How long a computed baseline is reused.
     */
    public const BASELINE_CACHE_SECONDS = 1800;

    /**
     * How long the last computed baseline stands in when a fresh one cannot be read.
     */
    public const BASELINE_FALLBACK_SECONDS = 21600;

    /**
     * Most recent completed minutes left out of the snapshot, as Cloudflare's analytics still fill them in.
     *
     * Adaptive analytics hold a minute about a minute after it ends, so the
     * minute that just ended is the only one left out.
     */
    public const ANALYTICS_DELAY_MINUTES = 1;

    /**
     * Latest snapshot minutes read again on the next run, so analytics Cloudflare added late are picked up.
     */
    public const ANALYTICS_REFRESH_MINUTES = 2;

    /**
     * Version of the cached minutes and baselines, raised whenever their shape changes so stale entries are not read.
     */
    public const CACHE_VERSION = 2;

    /**
     * Multiple of the median mitigated requests per minute still treated as the zone's usual volume.
     */
    public const MITIGATION_TOLERANCE = 1.5;

    public function __construct(protected CloudflareService $cloudflareService) {}

    /**
     * Why Cloudflare analytics could not be read during the last snapshot.
     */
    public function lastError(): ?string
    {
        return $this->cloudflareService->lastError();
    }

    /**
     * Snapshot of the minutes Cloudflare has completed analytics for, or null when Cloudflare or telemetry is unavailable.
     *
     * The window ends ANALYTICS_DELAY_MINUTES before the current minute; WAF
     * events are Laraowl's own and are counted up to $now.
     *
     * @param  array<string, bool|int|float>  $config
     * @return array{minutes: array<string, array{requests: int, mitigated: int, challenged: int, threat_ratio: float, error_rate: float, origin_failure_rate: float, origin_latency_ms: int, challenge_ratio: float|null, unique_ips: int, firewall_events: int, firewall_unique_ips: int}>, until: string, baseline_requests: float|null, baseline_mitigated: float|null, baseline_edge_requests: float|null, usual_mitigated: float, baseline_unique_ips: float|null, waf_events: int, waf_unique_ips: int, quiet_waf_events: int}|null
     */
    public function snapshot(Project $project, array $config, CarbonInterface $now): ?array
    {
        $until = $now->copy()->startOfMinute()->subMinutes(self::ANALYTICS_DELAY_MINUTES);
        $windowMinutes = max(
            (int) $config['spike_window_minutes'],
            (int) $config['quiet_window_minutes'],
            (int) $config['origin_failure_window_minutes'],
            (int) $config['origin_latency_window_minutes'],
            1,
        );
        $since = $until->copy()->subMinutes($windowMinutes);

        $traffic = $this->minuteTraffic($project, $since, $until);

        if ($traffic === null || ($baseline = $this->baseline($project, $until)) === null) {
            return null;
        }

        try {
            $errorRates = $this->errorRates($project, $since, $until);
            $uniqueIps = $this->uniqueIpsPerMinute($project, $since, $until);
            $waf = $this->wafEvents($project, $now->copy()->subMinutes((int) $config['waf_window_minutes']));
            $quietWaf = $this->wafEvents($project, $now->copy()->subMinutes((int) $config['quiet_window_minutes']));
        } catch (Throwable $e) {
            Log::error('Attack mode telemetry unavailable: '.$e->getMessage());

            return null;
        }

        $usualMitigated = ($baseline['mitigated'] ?? 0) * self::MITIGATION_TOLERANCE;
        $baselineEdgeRequests = $baseline['edge_requests'] ?? null;
        $minutes = [];

        for ($minute = $since->toImmutable(); $minute->lt($until); $minute = $minute->addMinute()) {
            $key = $minute->format('Y-m-d H:i');
            $requests = $traffic[$key]['requests'] ?? 0;
            $mitigated = $traffic[$key]['mitigated'] ?? 0;
            $failed = $traffic[$key]['failed'] ?? 0;
            $challenged = $traffic[$key]['challenged'] ?? 0;
            $firewall = $traffic[$key]['firewall'] ?? ['count' => 0, 'ips' => []];

            $minutes[$key] = [
                'requests' => $requests,
                'mitigated' => $mitigated,
                'challenged' => $challenged,
                'threat_ratio' => $this->percentage(max(0, $mitigated - $usualMitigated), max($requests, $mitigated)),
                'error_rate' => $errorRates[$key] ?? 0.0,
                'origin_failure_rate' => $this->percentage(min($failed, $requests), $requests),
                'origin_latency_ms' => $traffic[$key]['latency'] ?? 0,
                'challenge_ratio' => $baselineEdgeRequests > 0 ? round($challenged / $baselineEdgeRequests * 100, 2) : null,
                'unique_ips' => $uniqueIps[$key] ?? 0,
                'firewall_events' => $firewall['count'],
                'firewall_unique_ips' => count($firewall['ips']),
            ];
        }

        return [
            'minutes' => $minutes,
            'until' => $until->toIso8601String(),
            'baseline_requests' => $baseline['requests'],
            'baseline_mitigated' => $baseline['mitigated'] ?? null,
            'baseline_edge_requests' => $baselineEdgeRequests,
            'usual_mitigated' => $usualMitigated,
            'baseline_unique_ips' => $baseline['unique_ips'],
            'waf_events' => $waf['events'],
            'waf_unique_ips' => $waf['ips'],
            'quiet_waf_events' => $quietWaf['events'],
        ];
    }

    /**
     * Median requests, mitigated requests, edge requests and unique IPs per
     * minute over the last day, excluding the most recent minutes. A metric
     * without enough history is null.
     *
     * Edge requests also count the challenges of an active Under Attack Mode,
     * so the zone's usual traffic is not understated after long attacks.
     *
     * @return array{requests: float|null, mitigated: float|null, edge_requests: float|null, unique_ips: float|null}|null
     */
    public function baseline(Project $project, CarbonInterface $until): ?array
    {
        $cacheKey = 'attack_mode_baseline_'.self::CACHE_VERSION."_{$project->id}";

        if (($cached = Cache::get($cacheKey)) !== null) {
            return $cached;
        }

        $baselineUntil = $until->copy()->subMinutes(self::BASELINE_EXCLUDED_MINUTES);
        $baselineSince = $until->copy()->subHours(self::BASELINE_HOURS);

        $counts = $this->cloudflareService->getMinuteRequests($project, $baselineSince, $baselineUntil);

        if ($counts === null) {
            return Cache::get("{$cacheKey}_fallback");
        }

        try {
            $uniqueIps = $this->uniqueIpsPerMinute($project, $baselineSince, $baselineUntil);
        } catch (Throwable $e) {
            Log::error('Attack mode baseline telemetry unavailable: '.$e->getMessage());

            return Cache::get("{$cacheKey}_fallback");
        }

        $baseline = [
            'requests' => $this->median($counts['requests']),
            // Minutes without a mitigated request are missing from the response
            'mitigated' => $this->median(array_map(fn (string $minute) => $counts['mitigated'][$minute] ?? 0, array_keys($counts['requests']))),
            'edge_requests' => $this->median(array_map(fn (string $minute) => $counts['requests'][$minute] + ($counts['challenged'][$minute] ?? 0), array_keys($counts['requests']))),
            'unique_ips' => $this->median($uniqueIps),
        ];

        Cache::put($cacheKey, $baseline, self::BASELINE_CACHE_SECONDS);
        Cache::put("{$cacheKey}_fallback", $baseline, self::BASELINE_FALLBACK_SECONDS);

        return $baseline;
    }

    /**
     * Cloudflare traffic per minute between $since and $until, or null when it cannot be read.
     *
     * Minutes read before are cached and only the minutes not seen yet are
     * queried, together with the latest ANALYTICS_REFRESH_MINUTES, which
     * Cloudflare may still have been filling in. This keeps each run to a few
     * minutes of analytics instead of the whole quiet window, well within
     * Cloudflare's GraphQL rate limit budget.
     *
     * @return array<string, array{requests: int, mitigated: int, challenged?: int, failed?: int, latency?: int, firewall: array{count: int, ips: array<int, string>}}>|null
     */
    protected function minuteTraffic(Project $project, CarbonInterface $since, CarbonInterface $until): ?array
    {
        $cacheKey = 'attack_mode_minutes_'.self::CACHE_VERSION."_{$project->id}_".md5($project->settings['cloudflare']['zone_id'] ?? '');
        $cached = Cache::get($cacheKey, []);
        $fetchFrom = $since->toImmutable();
        $refreshFrom = $until->toImmutable()->subMinutes(self::ANALYTICS_REFRESH_MINUTES);

        while ($fetchFrom->lt($until) && $fetchFrom->lt($refreshFrom) && isset($cached[$fetchFrom->format('Y-m-d H:i')])) {
            $fetchFrom = $fetchFrom->addMinute();
        }

        if ($fetchFrom->lt($until)) {
            $traffic = $this->cloudflareService->getMinuteTraffic($project, $fetchFrom, $until);

            if ($traffic === null) {
                return null;
            }

            for ($minute = $fetchFrom; $minute->lt($until); $minute = $minute->addMinute()) {
                $key = $minute->format('Y-m-d H:i');
                $cached[$key] = [
                    'requests' => $traffic['requests'][$key] ?? 0,
                    'mitigated' => $traffic['mitigated'][$key] ?? 0,
                    'challenged' => $traffic['challenged'][$key] ?? 0,
                    'failed' => $traffic['failed'][$key] ?? 0,
                    'latency' => $traffic['latency'][$key] ?? 0,
                    'firewall' => $traffic['firewall'][$key] ?? ['count' => 0, 'ips' => []],
                ];
            }
        }

        $sinceKey = $since->format('Y-m-d H:i');
        $minutes = array_filter($cached, fn (string $key) => $key >= $sinceKey, ARRAY_FILTER_USE_KEY);

        Cache::put($cacheKey, $minutes, now()->addHours(2));

        return $minutes;
    }

    /**
     * HTTP 5xx share per minute, in percent.
     *
     * @return array<string, float>
     */
    protected function errorRates(Project $project, CarbonInterface $since, CarbonInterface $until): array
    {
        return RecordRollup::query()
            ->where('project_id', $project->id)
            ->where('type', 'request')
            ->where('bucket', '>=', $since)
            ->where('bucket', '<', $until)
            ->get(['bucket', 'count', 'server_error_count'])
            ->mapWithKeys(fn (RecordRollup $rollup) => [
                $rollup->bucket->format('Y-m-d H:i') => $this->percentage((int) $rollup->server_error_count, (int) $rollup->count),
            ])
            ->all();
    }

    /**
     * Distinct client IPs per minute seen in request telemetry.
     *
     * @return array<string, int>
     */
    protected function uniqueIpsPerMinute(Project $project, CarbonInterface $since, CarbonInterface $until): array
    {
        $minute = $this->minuteExpression('created_at');

        return Record::query()
            ->where('project_id', $project->id)
            ->where('type', 'request')
            ->where('created_at', '>=', $since)
            ->where('created_at', '<', $until)
            ->whereNotNull('ip')
            ->selectRaw("{$minute} as minute, count(distinct ip) as ips")
            ->groupByRaw($minute)
            ->toBase()
            ->get()
            ->mapWithKeys(fn (object $row) => [$row->minute => (int) $row->ips])
            ->all();
    }

    /**
     * High and critical risk WAF events recorded by Laraowl since the given time.
     *
     * @return array{events: int, ips: int}
     */
    protected function wafEvents(Project $project, CarbonInterface $since): array
    {
        $row = Record::query()
            ->join('issues', 'issues.id', '=', 'records.issue_id')
            ->where('records.project_id', $project->id)
            ->where('records.type', 'request')
            ->where('records.created_at', '>=', $since)
            ->where('issues.type', 'security')
            ->whereIn('issues.priority', ['high', 'critical'])
            ->selectRaw('count(*) as events, count(distinct records.ip) as ips')
            ->toBase()
            ->first();

        return ['events' => (int) ($row->events ?? 0), 'ips' => (int) ($row->ips ?? 0)];
    }

    /**
     * SQL that floors a timestamp column to a 'Y-m-d H:i' minute key.
     */
    protected function minuteExpression(string $column): string
    {
        return match (DB::connection()->getDriverName()) {
            'pgsql' => "to_char({$column}, 'YYYY-MM-DD HH24:MI')",
            'mysql', 'mariadb' => "DATE_FORMAT({$column}, '%Y-%m-%d %H:%i')",
            default => "strftime('%Y-%m-%d %H:%M', {$column})",
        };
    }

    /**
     * Median of the per-minute values, or null without enough minutes of history.
     *
     * @param  array<string, int|float>  $values
     */
    protected function median(array $values): ?float
    {
        if (count($values) < self::MIN_BASELINE_MINUTES) {
            return null;
        }

        $sorted = array_values($values);
        sort($sorted);
        $middle = intdiv(count($sorted), 2);

        return count($sorted) % 2 === 0
            ? ($sorted[$middle - 1] + $sorted[$middle]) / 2
            : (float) $sorted[$middle];
    }

    protected function percentage(int|float $part, int $total): float
    {
        return $total > 0 ? round($part / $total * 100, 2) : 0.0;
    }
}
