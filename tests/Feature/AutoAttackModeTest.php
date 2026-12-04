<?php

use App\Models\AttackModeEvent;
use App\Models\Integration;
use App\Models\Issue;
use App\Models\Project;
use App\Models\Record;
use App\Models\RecordRollup;
use App\Models\User;
use App\Services\AttackModeMetrics;
use App\Services\AttackModeService;
use App\Services\AutoAttackModeEvaluator;
use App\Services\CloudflareService;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Sleep;
use Inertia\Testing\AssertableInertia as Assert;

/**
 * In-memory stand-in for the Cloudflare zone used by the automation.
 */
class FakeCloudflareZone
{
    public string $level = 'high';

    public bool $readFails = false;

    /** Number of upcoming reads that time out. */
    public int $readTimeouts = 0;

    /** Cloudflare error returned for reads, as [status, code, message]. */
    public ?array $readError = null;

    public int $reads = 0;

    public bool $patchFails = false;

    /** Accept PATCH requests without actually changing the level. */
    public bool $patchIgnored = false;

    public bool $analyticsFails = false;

    /** Answer GraphQL queries like a depleted rate limit budget. */
    public bool $budgetDepleted = false;

    public int $analyticsQueries = 0;

    /** @var array<int, array{since: string, until: string}> Ranges of the traffic window queries */
    public array $windowQueries = [];

    /** Deny firewallEventsAdaptiveGroups like a Free plan zone. */
    public bool $firewallGroupsDenied = false;

    public int $deniedQueries = 0;

    public int $patches = 0;

    /** @var array<string, int> */
    public array $requests = [];

    /** @var array<string, int> Requests mitigated by the zone's own rules */
    public array $mitigated = [];

    /** @var array<string, int> Requests the origin left without a response (499/5xx) */
    public array $failed = [];

    /** @var array<string, int> Challenges issued by the security level, e.g. Under Attack Mode */
    public array $challenges = [];

    /** @var array<string, int> Security level challenges within the baseline history */
    public array $baselineChallenges = [];

    /** @var array<string, int> 95th percentile origin response time in milliseconds */
    public array $latency = [];

    /** Deny the origin response time like a zone whose plan lacks it. */
    public bool $latencyDenied = false;

    /** @var array<string, array<string, int>> minute => [ip => count] */
    public array $firewall = [];

    /** @var array<string, int> */
    public array $baseline = [];

    /** @var array<string, int> */
    public array $baselineMitigated = [];

    public function fake(): void
    {
        Http::fake(function (Request $request) {
            $url = $request->url();

            if (str_contains($url, 'example.test/hook')) {
                return Http::response('ok');
            }

            if (str_ends_with($url, '/settings/security_level')) {
                if ($request->method() === 'PATCH') {
                    $this->patches++;

                    if ($this->patchFails) {
                        return Http::response(['success' => false, 'errors' => [['code' => 10000, 'message' => 'Authentication error']]], 403);
                    }

                    if (! $this->patchIgnored) {
                        $this->level = $request['value'];
                    }

                    return Http::response(['success' => true, 'result' => ['value' => $this->level]]);
                }

                $this->reads++;

                if ($this->readTimeouts > 0) {
                    $this->readTimeouts--;

                    return Http::failedConnection('cURL error 28: Operation timed out after 10001 milliseconds with 0 bytes received');
                }

                if ($this->readError !== null) {
                    [$status, $code, $message] = $this->readError;

                    return Http::response(['success' => false, 'errors' => [['code' => $code, 'message' => $message]]], $status);
                }

                return $this->readFails
                    ? Http::response(['success' => false], 500)
                    : Http::response(['success' => true, 'result' => ['id' => 'security_level', 'value' => $this->level]]);
            }

            if (str_ends_with($url, '/graphql')) {
                $this->analyticsQueries++;

                if ($this->budgetDepleted) {
                    return Http::response(['data' => null, 'errors' => [[
                        'message' => 'Rate limiter budget depleted. Please try again after 5 minutes.',
                        'path' => null,
                        'extensions' => ['code' => 'budget'],
                    ]]]);
                }

                if ($this->analyticsFails) {
                    return Http::response(['errors' => [['message' => 'unavailable']]], 500);
                }

                $isGrouped = str_contains($request['query'], 'firewallEventsAdaptiveGroups');

                if ($isGrouped && $this->firewallGroupsDenied) {
                    $this->deniedQueries++;

                    return Http::response(['data' => null, 'errors' => [[
                        'message' => "zone 'zone-1' does not have access to the path",
                        'path' => ['viewer', 'zones', '0', 'firewall'],
                        'extensions' => ['code' => 'authz'],
                    ]]]);
                }

                if ($this->latencyDenied && str_contains($request['query'], 'originResponseDurationMsP95')) {
                    $this->deniedQueries++;

                    return Http::response(['data' => null, 'errors' => [[
                        'message' => "zone 'zone-1' does not have access to the field 'originresponsedurationmsp95' from the path",
                        'path' => ['viewer', 'zones', '0', 'latency'],
                        'extensions' => ['code' => 'authz'],
                    ]]]);
                }

                $isWindow = str_contains($request['query'], 'firewallEventsAdaptive');

                if ($isWindow) {
                    $this->windowQueries[] = ['since' => $request['variables']['since'], 'until' => $request['variables']['until']];
                }
                $requests = $isWindow ? $this->requests : $this->baseline;

                if (! str_contains($request['query'], 'securityAction_notin: $challenges')) {
                    foreach ($isWindow ? $this->challenges : [] as $minute => $count) {
                        $requests[$minute] = ($requests[$minute] ?? 0) + $count;
                    }
                }

                $zone = [
                    'requests' => $this->groups($requests),
                    'mitigated' => $this->groups($isWindow ? $this->mitigated : $this->baselineMitigated),
                    'challenged' => $this->groups($isWindow ? $this->challenges : $this->baselineChallenges),
                ];

                if ($isWindow) {
                    $zone['failed'] = $this->groups($this->failed);
                    $zone['latency'] = collect($this->latency)
                        ->map(fn (int $ms, string $minute) => ['quantiles' => ['originResponseDurationMsP95' => $ms], 'dimensions' => ['datetimeMinute' => $this->iso($minute)]])
                        ->values()
                        ->all();

                    // Raw events carry one sampled row per IP and minute, weighted by sampleInterval
                    $zone['firewall'] = collect($this->firewall)->flatMap(fn (array $ips, string $minute) => collect($ips)
                        ->map(fn (int $count, string $ip) => $isGrouped
                            ? ['count' => $count, 'dimensions' => ['datetimeMinute' => $this->iso($minute), 'clientIP' => $ip]]
                            : ['datetime' => $this->iso($minute), 'clientIP' => $ip, 'sampleInterval' => $count])
                        ->values())->all();
                }

                return Http::response(['data' => ['viewer' => ['zones' => [$zone]]], 'errors' => null]);
            }

            return Http::response(['success' => true]);
        });
    }

    /**
     * Fill the baseline with the given number of minutes at a constant rate.
     */
    public function withBaseline(int $minutes, int $requestsPerMinute, int $mitigatedPerMinute = 0): self
    {
        for ($i = 1; $i <= $minutes; $i++) {
            $minute = now()->startOfMinute()->subMinutes(AttackModeMetrics::BASELINE_EXCLUDED_MINUTES + $i)->format('Y-m-d H:i');
            $this->baseline[$minute] = $requestsPerMinute;

            if ($mitigatedPerMinute > 0) {
                $this->baselineMitigated[$minute] = $mitigatedPerMinute;
            }
        }

        return $this;
    }

    /**
     * @param  array<string, int>  $series
     * @return array<int, array<string, mixed>>
     */
    protected function groups(array $series): array
    {
        return collect($series)
            ->map(fn (int $count, string $minute) => ['count' => $count, 'dimensions' => ['datetimeMinute' => $this->iso($minute)]])
            ->values()
            ->all();
    }

    protected function iso(string $minute): string
    {
        return Carbon::createFromFormat('Y-m-d H:i', $minute)->utc()->format('Y-m-d\TH:i:00\Z');
    }
}

function autoAttackProject(array $config = [], array $firewallSettings = []): Project
{
    $user = User::factory()->create();

    return Project::factory()->create([
        'team_id' => $user->currentTeam->id,
        'settings' => [
            'cloudflare' => ['api_token' => 'token', 'zone_id' => 'zone-1'],
            'auto_attack_mode' => array_merge(['enabled' => true], $config),
            'firewall_settings' => $firewallSettings,
        ],
    ]);
}

function autoAttackRoute(string $name, Project $project): string
{
    return route($name, ['current_team' => $project->team->slug, 'project' => $project->slug]);
}

/**
 * A minute counted back from the latest one evaluated, which trails the current minute by the analytics delay.
 */
function minuteKey(int $minutesAgo): string
{
    return now()->startOfMinute()->subMinutes(AttackModeMetrics::ANALYTICS_DELAY_MINUTES + $minutesAgo)->format('Y-m-d H:i');
}

function runAutoAttackMode(): void
{
    test()->artisan('firewall:auto-attack-mode')->assertSuccessful();
}

function attackState(Project $project): array
{
    return $project->fresh()->settings['firewall_settings'];
}

/**
 * Laraowl WAF events: records linked to a high risk security issue.
 */
function wafEvents(Project $project, int $count, int $ips, int $minutesAgo = 0): void
{
    $issue = Issue::create([
        'project_id' => $project->id,
        'hash' => md5(uniqid()),
        'type' => 'security',
        'title' => 'Security Issue: HIGH Risk',
        'message' => 'test',
        'status' => 'open',
        'priority' => 'high',
        'first_seen_at' => now(),
        'last_seen_at' => now(),
    ]);

    for ($i = 0; $i < $count; $i++) {
        Record::factory()->create([
            'project_id' => $project->id,
            'issue_id' => $issue->id,
            'ip' => '10.0.0.'.($i % $ips),
            'created_at' => now()->subMinutes($minutesAgo)->subSeconds(5),
        ]);
    }
}

function serverErrors(Project $project, string $minute, int $count, int $errors): void
{
    RecordRollup::create([
        'project_id' => $project->id,
        'type' => 'request',
        'bucket' => Carbon::createFromFormat('Y-m-d H:i', $minute)->startOfMinute(),
        'count' => $count,
        'server_error_count' => $errors,
    ]);
}

/**
 * A spiking minute with a threat signal from few IPs, so only the traffic criterion can match.
 */
function spikeMinute(FakeCloudflareZone $zone, string $minute, int $requests = 1000): void
{
    $zone->requests[$minute] = $requests;
    $zone->mitigated[$minute] = (int) ($requests * 0.15);
    $zone->firewall[$minute] = ['1.1.1.1' => (int) ($requests * 0.08), '2.2.2.2' => (int) ($requests * 0.07)];
}

/**
 * Minutes at the usual request rate in which the origin left the given share of requests unanswered.
 */
function failingOrigin(FakeCloudflareZone $zone, array $minutesAgo, int $requests = 1000, float $failedShare = 0.8): void
{
    foreach ($minutesAgo as $ago) {
        $zone->requests[minuteKey($ago)] = $requests;
        $zone->failed[minuteKey($ago)] = (int) ($requests * $failedShare);
    }
}

function autoEnabledState(int $minutesAgo): array
{
    return [
        'attack_mode' => true,
        'attack_mode_state' => [
            'source' => AttackModeEvent::SOURCE_AUTOMATIC,
            'changed_at' => now()->subMinutes($minutesAgo)->toIso8601String(),
            'reason' => 'Traffic spike',
        ],
    ];
}

beforeEach(function () {
    Sleep::fake();
    $this->travelTo(Carbon::parse('2026-09-25 12:00:00'));
    $this->zone = new FakeCloudflareZone;
    $this->zone->fake();
});

test('auto attack mode is disabled by default for existing projects', function () {
    $user = User::factory()->create();
    $project = Project::factory()->create([
        'team_id' => $user->currentTeam->id,
        'settings' => ['cloudflare' => ['api_token' => 'token', 'zone_id' => 'zone-1']],
    ]);
    wafEvents($project, 50, 10);

    runAutoAttackMode();

    expect($this->zone->patches)->toBe(0)
        ->and($project->attackModeEvents()->count())->toBe(0);

    $this->actingAs($user)
        ->get(autoAttackRoute('firewall.auto-attack-mode', $project))
        ->assertInertia(fn (Assert $page) => $page
            ->component('projects/firewall/auto-attack-mode')
            ->where('config.enabled', false)
            ->where('config.request_rate_threshold', 300)
            ->where('config.quiet_window_minutes', 15)
        );
});

test('a traffic spike with a threat signal enables attack mode only after three consecutive minutes', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 50);

    spikeMinute($this->zone, minuteKey(1));
    runAutoAttackMode();
    expect($this->zone->level)->toBe('high');

    $this->travel(1)->minutes();
    spikeMinute($this->zone, minuteKey(1));
    runAutoAttackMode();
    expect($this->zone->level)->toBe('high');

    $this->travel(1)->minutes();
    spikeMinute($this->zone, minuteKey(1));
    runAutoAttackMode();

    $state = attackState($project);

    expect($this->zone->level)->toBe('under_attack')
        ->and($this->zone->patches)->toBe(1)
        ->and($state['attack_mode'])->toBeTrue()
        ->and($state['attack_mode_state']['source'])->toBe('automatic')
        ->and($state['attack_mode_state']['reason'])->toContain('3 consecutive minutes')
        ->and($state['attack_mode_state']['metrics']['requests_per_minute'])->toBe(1000)
        ->and($state['attack_mode_state']['metrics']['baseline_requests'])->toEqual(50);

    $event = $project->attackModeEvents()->sole();
    expect($event->action)->toBe('enabled')
        ->and($event->source)->toBe('automatic');
});

test('a spike interrupted by a normal minute does not enable attack mode', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 50);

    spikeMinute($this->zone, minuteKey(3));
    $this->zone->requests[minuteKey(2)] = 60;
    spikeMinute($this->zone, minuteKey(1));

    runAutoAttackMode();

    expect($this->zone->level)->toBe('high')
        ->and($project->attackModeEvents()->count())->toBe(0);
});

test('a 5xx signal also qualifies a traffic spike', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 50);

    foreach ([1, 2, 3] as $ago) {
        $this->zone->requests[minuteKey($ago)] = 1000;
        serverErrors($project, minuteKey($ago), 100, 20);
    }

    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and(attackState($project)['attack_mode_state']['reason'])->toContain('5xx rate');
});

test('a unique IP surge also qualifies a traffic spike', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 50);

    // Baseline: two distinct IPs per minute over the last day
    for ($i = 16; $i < 100; $i++) {
        foreach (['9.9.9.1', '9.9.9.2'] as $ip) {
            Record::factory()->create(['project_id' => $project->id, 'ip' => $ip, 'created_at' => now()->subMinutes($i)->startOfMinute()->addSeconds(10)]);
        }
    }

    foreach ([1, 2, 3] as $ago) {
        $this->zone->requests[minuteKey($ago)] = 1000;

        for ($ip = 0; $ip < 6; $ip++) {
            Record::factory()->create(['project_id' => $project->id, 'ip' => "8.8.8.{$ip}", 'created_at' => Carbon::parse(minuteKey($ago))->addSeconds(10)]);
        }
    }

    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and(attackState($project)['attack_mode_state']['reason'])->toContain('unique IPs');
});

test('an organic spike without threat, 5xx or IP signals does not enable attack mode', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 50);

    foreach (range(1, 15) as $ago) {
        $this->zone->requests[minuteKey($ago)] = 2000;
        $this->zone->mitigated[minuteKey($ago)] = 10;
        $this->zone->firewall[minuteKey($ago)] = ['1.1.1.1' => 10];
        serverErrors($project, minuteKey($ago), 500, 5);
    }

    runAutoAttackMode();

    expect($this->zone->level)->toBe('high')
        ->and($this->zone->patches)->toBe(0)
        ->and($project->attackModeEvents()->count())->toBe(0);
});

test('high risk waf events enable attack mode only within the rolling window', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 50);

    wafEvents($project, 20, 5, minutesAgo: 3);
    runAutoAttackMode();
    expect($this->zone->level)->toBe('high');

    wafEvents($project, 19, 5, minutesAgo: 1);
    runAutoAttackMode();
    expect($this->zone->level)->toBe('high');

    wafEvents($project, 1, 1, minutesAgo: 0);
    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and(attackState($project)['attack_mode_state']['reason'])->toContain('20 high/critical WAF events from 5 IPs');
});

test('waf events from too few IPs do not enable attack mode', function () {
    autoAttackProject();
    $this->zone->withBaseline(120, 50);

    wafEvents(Project::first(), 40, 4);
    runAutoAttackMode();

    expect($this->zone->level)->toBe('high');
});

test('a cloudflare firewall event spike enables attack mode', function (int $ips, string $expected) {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 5000);

    $this->zone->requests[minuteKey(1)] = 5000;
    $this->zone->firewall[minuteKey(1)] = collect(range(1, $ips))->mapWithKeys(fn ($i) => ["7.7.7.{$i}" => intdiv(120, $ips) + 1])->all();

    runAutoAttackMode();

    expect($this->zone->level)->toBe($expected);

    if ($expected === 'under_attack') {
        expect(attackState($project)['attack_mode_state']['reason'])->toContain('Cloudflare block/challenge events');
    }
})->with([
    'from many IPs' => [12, 'under_attack'],
    'from too few IPs' => [9, 'high'],
]);

test('a cloudflare firewall event spike only counts events above the usual volume', function (int $eventsPerIp, string $expected) {
    $project = autoAttackProject();
    // Usually 100 mitigated requests per minute, so up to 150 is normal
    $this->zone->withBaseline(120, 5000, mitigatedPerMinute: 100);

    $this->zone->requests[minuteKey(1)] = 5000;
    $this->zone->firewall[minuteKey(1)] = collect(range(1, 12))->mapWithKeys(fn ($i) => ["7.7.7.{$i}" => $eventsPerIp])->all();

    runAutoAttackMode();

    expect($this->zone->level)->toBe($expected);

    if ($expected === 'under_attack') {
        expect(attackState($project)['attack_mode_state']['reason'])->toContain('264 Cloudflare block/challenge events (usually up to 150) from 12 IPs');
    }
})->with([
    'within the usual volume' => [20, 'high'],
    'well above the usual volume' => [22, 'under_attack'],
]);

test('zones without grouped firewall analytics fall back to raw firewall events', function () {
    $project = autoAttackProject();
    $this->zone->firewallGroupsDenied = true;
    $this->zone->withBaseline(120, 5000);

    runAutoAttackMode();

    expect($this->zone->level)->toBe('high')
        ->and($project->attackModeEvents()->count())->toBe(0);

    $this->travel(1)->minutes();
    $this->zone->requests[minuteKey(1)] = 5000;
    $this->zone->firewall[minuteKey(1)] = collect(range(1, 12))->mapWithKeys(fn ($i) => ["7.7.7.{$i}" => 11])->all();

    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and(attackState($project)['attack_mode_state']['reason'])->toContain('132 Cloudflare block/challenge events from 12 IPs')
        ->and($this->zone->deniedQueries)->toBe(1);
});

test('without enough baseline history only the absolute thresholds apply', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(30, 1000);

    foreach ([1, 2, 3] as $ago) {
        spikeMinute($this->zone, minuteKey($ago), 400);
    }

    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and(attackState($project)['attack_mode_state']['metrics']['baseline_requests'])->toBeNull();
});

test('with enough baseline history a spike below the baseline multiplier does not enable attack mode', function () {
    autoAttackProject();
    $this->zone->withBaseline(120, 200);

    foreach ([1, 2, 3] as $ago) {
        spikeMinute($this->zone, minuteKey($ago), 400);
    }

    runAutoAttackMode();

    expect($this->zone->level)->toBe('high');
});

test('only mitigations above the usual volume of the zone are a threat signal', function (int $mitigated, string $expected) {
    autoAttackProject();
    // A zone that blocks bots around the clock: 20% of its usual traffic
    $this->zone->withBaseline(120, 100, mitigatedPerMinute: 20);

    foreach ([1, 2, 3] as $ago) {
        $this->zone->requests[minuteKey($ago)] = 400;
        $this->zone->mitigated[minuteKey($ago)] = $mitigated;
    }

    runAutoAttackMode();

    expect($this->zone->level)->toBe($expected);
})->with([
    'usual bot blocking' => [60, 'high'],
    'mitigations far above usual' => [100, 'under_attack'],
]);

test('an automatically enabled mode is disabled after the quiet window but not before the minimum active time', function () {
    $this->zone->level = 'under_attack';
    $project = autoAttackProject(firewallSettings: autoEnabledState(0));
    $this->zone->withBaseline(120, 50);

    $this->travel(9)->minutes();
    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and($this->zone->patches)->toBe(0);

    $this->travel(1)->minutes();
    runAutoAttackMode();

    $state = attackState($project);

    expect($this->zone->level)->toBe('high')
        ->and($this->zone->patches)->toBe(1)
        ->and($state['attack_mode'])->toBeFalse()
        ->and($state['attack_mode_state']['source'])->toBe('automatic')
        ->and($state['attack_mode_state']['auto_disabled_at'])->not->toBeNull()
        ->and($project->attackModeEvents()->latest('id')->first()->action)->toBe('disabled');
});

test('a breach inside the quiet window restarts the countdown', function () {
    $this->zone->level = 'under_attack';
    $project = autoAttackProject(firewallSettings: autoEnabledState(60));
    $this->zone->withBaseline(120, 50);

    // Threat ratio breach 8 minutes ago: only 7 quiet minutes so far
    $this->zone->requests[minuteKey(8)] = 100;
    $this->zone->mitigated[minuteKey(8)] = 10;

    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and(attackState($project)['attack_mode_state']['quiet_since'])->toBe(Carbon::parse(minuteKey(7))->toIso8601String());

    $this->travel(7)->minutes();
    runAutoAttackMode();
    expect($this->zone->level)->toBe('under_attack');

    $this->travel(1)->minutes();
    runAutoAttackMode();
    expect($this->zone->level)->toBe('high');
});

test("under attack mode's own challenges are not counted as requests", function () {
    $this->zone->level = 'under_attack';
    $project = autoAttackProject(firewallSettings: autoEnabledState(60));
    $this->zone->withBaseline(120, 500);

    // Visitors without clearance yet: well below the zone's usual traffic
    foreach (range(1, 15) as $ago) {
        $this->zone->requests[minuteKey($ago)] = 500;
        $this->zone->challenges[minuteKey($ago)] = 100;
    }

    runAutoAttackMode();

    $metrics = attackState($project)['attack_mode_state']['metrics'];

    expect($this->zone->level)->toBe('high')
        ->and($metrics['requests_per_minute'])->toBe(500)
        ->and($metrics['challenged_per_minute'])->toBe(100)
        ->and($metrics['challenge_ratio'])->toEqual(20);
});

test('an attack still hitting the under attack mode challenge keeps an automatic mode active', function () {
    $this->zone->level = 'under_attack';
    $project = autoAttackProject(firewallSettings: autoEnabledState(60));
    $this->zone->withBaseline(120, 500);

    // Only the visitors who passed the challenge reach the origin, the attack keeps being challenged
    foreach (range(1, 15) as $ago) {
        $this->zone->requests[minuteKey($ago)] = 300;
        $this->zone->challenges[minuteKey($ago)] = 1500;
    }

    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and(attackState($project)['attack_mode_state']['quiet_since'])->toBeNull();

    // The attack fades: challenges drop below 75% of the usual 500 requests per minute
    $this->travel(15)->minutes();

    foreach (range(1, 15) as $ago) {
        $this->zone->requests[minuteKey($ago)] = 300;
        $this->zone->challenges[minuteKey($ago)] = 370;
    }

    runAutoAttackMode();

    expect($this->zone->level)->toBe('high')
        ->and($project->attackModeEvents()->latest('id')->first()->action)->toBe('disabled');
});

test('the usual traffic for challenges includes the challenges of earlier attacks', function () {
    $this->zone->level = 'under_attack';
    autoAttackProject(firewallSettings: autoEnabledState(60));
    // Under Attack Mode was on before: requests passing it were few, most traffic was challenged
    $this->zone->withBaseline(120, 100);

    foreach (array_keys($this->zone->baseline) as $minute) {
        $this->zone->baselineChallenges[$minute] = 400;
    }

    foreach (range(1, 15) as $ago) {
        $this->zone->requests[minuteKey($ago)] = 100;
        $this->zone->challenges[minuteKey($ago)] = 300;
    }

    runAutoAttackMode();

    // 300 challenges are 60% of the usual 500 edge requests
    expect($this->zone->level)->toBe('high');
});

test('a steady background of mitigated requests does not keep an automatic mode active', function () {
    $this->zone->level = 'under_attack';
    autoAttackProject(firewallSettings: autoEnabledState(60));
    $this->zone->withBaseline(120, 500, mitigatedPerMinute: 100);

    // Night traffic: fewer visitors, the same blocked bots
    foreach (range(1, 15) as $ago) {
        $this->zone->requests[minuteKey($ago)] = 250;
        $this->zone->mitigated[minuteKey($ago)] = 120;
    }

    runAutoAttackMode();

    expect($this->zone->level)->toBe('high');
});

test('the latest minutes are left out while cloudflare analytics catch up', function () {
    $this->zone->level = 'under_attack';
    $project = autoAttackProject(firewallSettings: autoEnabledState(60));
    $this->zone->withBaseline(120, 500);

    foreach (range(1, 15) as $ago) {
        $this->zone->requests[minuteKey($ago)] = 500;
    }

    // The minute that just ended, which Cloudflare is still filling in: few requests so far, mitigations already counted
    foreach ([1] as $ago) {
        $minute = now()->startOfMinute()->subMinutes($ago)->format('Y-m-d H:i');
        $this->zone->requests[$minute] = 50;
        $this->zone->mitigated[$minute] = 40;
    }

    runAutoAttackMode();

    expect($this->zone->level)->toBe('high')
        ->and(attackState($project)['attack_mode_state']['metrics']['minute'])->toBe(minuteKey(1));
});

test('a new high risk waf event keeps an automatic mode active', function () {
    $this->zone->level = 'under_attack';
    autoAttackProject(firewallSettings: autoEnabledState(60));
    $this->zone->withBaseline(120, 50);

    wafEvents(Project::first(), 1, 1, minutesAgo: 10);
    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack');
});

test('a manually enabled mode is never disabled by automation', function () {
    $project = autoAttackProject();
    $user = User::first();

    $this->actingAs($user)
        ->post(autoAttackRoute('firewall.attack-mode.toggle', $project), ['enabled' => true])
        ->assertSessionHasNoErrors();

    expect(attackState($project)['attack_mode_state']['source'])->toBe('manual');

    $this->zone->withBaseline(120, 50);
    $this->travel(60)->minutes();
    runAutoAttackMode();
    $this->travel(6)->hours();
    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and($this->zone->patches)->toBe(1)
        ->and($project->attackModeEvents()->pluck('action')->all())->toBe(['enabled', 'suppressed'])
        ->and($project->attackModeEvents()->latest('id')->first()->reason)->toContain('never disabled by automation');
});

test('a stored manual release time no longer lets automation disable a manual mode', function () {
    $project = autoAttackProject(['manual_release_minutes' => 60]);

    $this->actingAs(User::first())
        ->post(autoAttackRoute('firewall.attack-mode.toggle', $project), ['enabled' => true])
        ->assertSessionHasNoErrors();

    $this->zone->withBaseline(120, 50);
    $this->travel(3)->hours();
    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and(attackState($project)['attack_mode_state']['source'])->toBe('manual');
});

test('a mode enabled outside laraowl is never disabled by automation', function () {
    $this->zone->level = 'under_attack';
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 50);

    runAutoAttackMode();
    $this->travel(3)->hours();
    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and($this->zone->patches)->toBe(0)
        ->and(attackState($project)['attack_mode_state']['source'])->toBe('manual');
});

test('a manual disable pauses automatic enabling for the cooldown', function () {
    $this->zone->level = 'under_attack';
    $project = autoAttackProject(firewallSettings: autoEnabledState(5));

    $this->actingAs(User::first())
        ->post(autoAttackRoute('firewall.attack-mode.toggle', $project), ['enabled' => false])
        ->assertSessionHasNoErrors();

    expect($this->zone->level)->toBe('high')
        ->and(attackState($project)['attack_mode_state']['manual_disabled_at'])->not->toBeNull();

    $this->zone->withBaseline(120, 50);
    $this->travel(29)->minutes();
    wafEvents($project, 30, 10);
    runAutoAttackMode();

    expect($this->zone->level)->toBe('high')
        ->and($project->attackModeEvents()->latest('id')->first()->action)->toBe('suppressed');

    $this->travel(1)->minutes();
    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and(attackState($project)['attack_mode_state']['source'])->toBe('automatic');
});

test('an automatic disable blocks re-enabling for the cooldown except for the critical waf criterion', function () {
    $project = autoAttackProject(firewallSettings: [
        'attack_mode' => false,
        'attack_mode_state' => ['source' => 'automatic', 'auto_disabled_at' => now()->subMinutes(5)->toIso8601String()],
    ]);
    $this->zone->withBaseline(120, 50);

    foreach ([1, 2, 3] as $ago) {
        spikeMinute($this->zone, minuteKey($ago));
    }

    runAutoAttackMode();

    expect($this->zone->level)->toBe('high')
        ->and($project->attackModeEvents()->sole()->action)->toBe('suppressed');

    wafEvents($project, 20, 5);
    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack');
});

test('a cloudflare error keeps local and actual state in sync and is audited and alerted', function () {
    $project = autoAttackProject();
    $rule = $project->alertRules()->create(['name' => 'Attack Mode', 'event_type' => 'attack_mode', 'settings' => [], 'is_enabled' => true]);
    $rule->integrations()->attach(Integration::create([
        'project_id' => $project->id, 'type' => 'webhook', 'name' => 'Hook', 'data' => ['url' => 'https://example.test/hook'], 'is_enabled' => true,
    ])->id);

    $this->zone->withBaseline(120, 50);
    $this->zone->patchFails = true;
    wafEvents($project, 20, 5);

    runAutoAttackMode();

    $state = attackState($project);
    $event = $project->attackModeEvents()->sole();

    expect($this->zone->level)->toBe('high')
        ->and($state['attack_mode'] ?? false)->toBeFalse()
        ->and($state['attack_mode_state']['last_error'])->toContain('Authentication error')
        ->and($event->action)->toBe('failed')
        ->and($event->reason)->toContain('Authentication error');

    Http::assertSent(fn (Request $request) => $request->url() === 'https://example.test/hook'
        && $request['title'] === '⚠️ Attack Mode automation failed');
});

test('an unconfirmed security level change is treated as a failure', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 50);
    $this->zone->patchIgnored = true;
    wafEvents($project, 20, 5);

    runAutoAttackMode();

    expect(attackState($project)['attack_mode'] ?? false)->toBeFalse()
        ->and($project->attackModeEvents()->sole()->reason)->toContain("instead of 'under_attack'");
});

test('unavailable cloudflare or telemetry leaves the mode unchanged', function (string $failure) {
    $this->zone->level = 'under_attack';
    $project = autoAttackProject(firewallSettings: autoEnabledState(60));
    $this->zone->withBaseline(120, 50);
    $this->zone->{$failure} = true;

    runAutoAttackMode();
    $this->travel(AutoAttackModeEvaluator::METRICS_FAILURE_GRACE_MINUTES)->minutes();
    runAutoAttackMode();
    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and($this->zone->patches)->toBe(0)
        ->and(attackState($project)['attack_mode'])->toBeTrue()
        ->and($project->attackModeEvents()->sole()->action)->toBe('failed');
})->with([
    'security level unreadable' => ['readFails'],
    'analytics unavailable' => ['analyticsFails'],
]);

test('a brief analytics outage is not audited and clears once metrics are read again', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 50);
    $this->zone->analyticsFails = true;

    runAutoAttackMode();
    $this->travel(AutoAttackModeEvaluator::METRICS_FAILURE_GRACE_MINUTES - 1)->minutes();
    runAutoAttackMode();

    expect($project->attackModeEvents()->count())->toBe(0)
        ->and(attackState($project)['attack_mode_state']['last_error'])->toContain('Could not read traffic metrics');

    $this->zone->analyticsFails = false;
    runAutoAttackMode();

    expect(attackState($project)['attack_mode_state']['metrics_failed_since'])->toBeNull()
        ->and(attackState($project)['attack_mode_state']['last_error'])->toBeNull();

    $this->zone->analyticsFails = true;
    $this->travel(1)->minutes();
    runAutoAttackMode();

    expect($project->attackModeEvents()->count())->toBe(0);
});

test('a depleted cloudflare analytics budget pauses queries until it recovers', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 50);
    runAutoAttackMode();

    $this->zone->budgetDepleted = true;
    $this->travel(1)->minutes();
    runAutoAttackMode();
    $queries = $this->zone->analyticsQueries;

    $this->travel(CloudflareService::GRAPHQL_RATE_LIMIT_PAUSE_MINUTES - 1)->minutes();
    runAutoAttackMode();

    expect($this->zone->analyticsQueries)->toBe($queries)
        ->and(attackState($project)['attack_mode_state']['last_error'])->toContain('rate limit reached')
        ->and($project->attackModeEvents()->count())->toBe(0);

    $this->zone->budgetDepleted = false;
    $this->travel(1)->minutes();
    runAutoAttackMode();

    expect($this->zone->analyticsQueries)->toBe($queries + 1)
        ->and(attackState($project)['attack_mode_state']['last_error'])->toBeNull();
});

test('only minutes not read before and the latest minutes are queried from cloudflare', function () {
    autoAttackProject(['quiet_window_minutes' => 60]);
    $this->zone->withBaseline(120, 50);

    runAutoAttackMode();
    $this->travel(1)->minutes();
    runAutoAttackMode();

    expect($this->zone->windowQueries)->toHaveCount(2)
        ->and(Carbon::parse($this->zone->windowQueries[1]['since'])->diffInMinutes(Carbon::parse($this->zone->windowQueries[1]['until'])))
        ->toEqual(AttackModeMetrics::ANALYTICS_REFRESH_MINUTES);
});

test('the latest minutes are read again so analytics cloudflare added late are picked up', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 1000);
    $cacheKey = 'attack_mode_minutes_'.AttackModeMetrics::CACHE_VERSION."_{$project->id}_".md5('zone-1');
    $minute = minuteKey(1);

    // Cloudflare has only counted part of the latest minute so far
    $this->zone->requests[$minute] = 100;
    runAutoAttackMode();

    expect(Cache::get($cacheKey)[$minute]['requests'])->toBe(100);

    $this->zone->requests[$minute] = 900;
    $this->travel(1)->minutes();
    runAutoAttackMode();

    expect(Cache::get($cacheKey)[$minute]['requests'])->toBe(900);

    // Once older than the refresh window the minute is final
    $this->zone->requests[$minute] = 5000;
    $this->travel(AttackModeMetrics::ANALYTICS_REFRESH_MINUTES)->minutes();
    runAutoAttackMode();

    expect(Cache::get($cacheKey)[$minute]['requests'])->toBe(900);
});

test('a security level read that keeps timing out is retried and audited once as a timeout', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 50);
    $this->zone->readTimeouts = 4;

    runAutoAttackMode();
    runAutoAttackMode();

    $reason = 'Could not read the current security level, attack mode left unchanged. Cloudflare API did not respond within 10 seconds (2 attempts).';

    expect($this->zone->reads)->toBe(4)
        ->and($this->zone->patches)->toBe(0)
        ->and(attackState($project)['attack_mode_state']['last_error'])->toBe($reason)
        ->and($project->attackModeEvents()->sole()->reason)->toBe($reason);
});

test('a single slow security level read is retried without a failure', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 50);
    $this->zone->readTimeouts = 1;

    runAutoAttackMode();

    expect($this->zone->reads)->toBe(2)
        ->and($project->attackModeEvents()->exists())->toBeFalse()
        ->and(attackState($project)['attack_mode_state']['last_error'])->toBeNull();
});

test('a rejected security level read is logged and audited with the cloudflare error', function () {
    Log::spy();
    $project = autoAttackProject();
    $this->zone->readError = [403, 9109, 'Unauthorized to access requested resource'];

    runAutoAttackMode();

    expect($this->zone->reads)->toBe(1)
        ->and($project->attackModeEvents()->sole()->reason)->toBe(
            'Could not read the current security level, attack mode left unchanged. Cloudflare API returned HTTP 403: Unauthorized to access requested resource (code 9109). Check the zone ID and that the API token has the Zone Settings: Read permission.'
        );

    Log::shouldHaveReceived('error')
        ->withArgs(fn (string $message) => str_starts_with($message, 'Cloudflare Security Level Fetch Failed: 403'))
        ->once();
});

test('repeated runs are idempotent', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 50);
    wafEvents($project, 20, 5);

    runAutoAttackMode();
    runAutoAttackMode();
    $this->travel(1)->minutes();
    wafEvents($project, 20, 5);
    runAutoAttackMode();

    expect($this->zone->patches)->toBe(1)
        ->and($project->attackModeEvents()->where('action', 'enabled')->count())->toBe(1);
});

test('a mode enabled outside laraowl is adopted as manual without patching', function () {
    $this->zone->level = 'under_attack';
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 50);

    runAutoAttackMode();

    $state = attackState($project);

    expect($this->zone->patches)->toBe(0)
        ->and($state['attack_mode'])->toBeTrue()
        ->and($state['attack_mode_state']['source'])->toBe('manual');
});

test('automatic changes notify the project integrations', function () {
    $project = autoAttackProject();
    $rule = $project->alertRules()->create(['name' => 'Attack Mode', 'event_type' => 'attack_mode', 'settings' => [], 'is_enabled' => true]);
    $rule->integrations()->attach(Integration::create([
        'project_id' => $project->id, 'type' => 'webhook', 'name' => 'Hook', 'data' => ['url' => 'https://example.test/hook'], 'is_enabled' => true,
    ])->id);

    $this->zone->withBaseline(120, 50);
    wafEvents($project, 20, 5);

    runAutoAttackMode();

    Http::assertSent(fn (Request $request) => $request->url() === 'https://example.test/hook'
        && $request['title'] === '🛡️ Under Attack Mode enabled automatically'
        && $request['fields']['Project'] === $project->name
        && $request['fields']['Waf Events'] === 20
        && str_contains($request['message'], 'WAF events'));
});

test('manual changes are audited', function () {
    $project = autoAttackProject();

    $this->actingAs(User::first())
        ->post(autoAttackRoute('firewall.attack-mode.toggle', $project), ['enabled' => true])
        ->assertRedirect();

    $event = $project->attackModeEvents()->sole();

    expect($event->action)->toBe('enabled')
        ->and($event->source)->toBe('manual')
        ->and(attackState($project)['attack_mode'])->toBeTrue();
});

test('a failed manual change is audited and reported', function () {
    $project = autoAttackProject();
    $this->zone->patchFails = true;

    $this->actingAs(User::first())
        ->post(autoAttackRoute('firewall.attack-mode.toggle', $project), ['enabled' => true])
        ->assertSessionHasErrors('error');

    expect($project->attackModeEvents()->sole()->action)->toBe('failed')
        ->and(attackState($project)['attack_mode'] ?? false)->toBeFalse();
});

test('auto attack mode settings can be saved', function () {
    $project = autoAttackProject(['enabled' => false]);

    $payload = array_merge(AttackModeService::DEFAULTS, [
        'enabled' => true,
        'request_rate_threshold' => 500,
        'quiet_window_minutes' => 20,
    ]);

    $this->actingAs(User::first())
        ->patch(autoAttackRoute('firewall.auto-attack-mode.update', $project), $payload)
        ->assertSessionHasNoErrors()
        ->assertRedirect();

    $config = $project->fresh()->settings['auto_attack_mode'];

    expect($config['enabled'])->toBeTrue()
        ->and($config['request_rate_threshold'])->toBe(500)
        ->and($config['quiet_window_minutes'])->toBe(20);
});

test('auto attack mode settings are validated', function () {
    $project = autoAttackProject();

    $this->actingAs(User::first())
        ->patch(autoAttackRoute('firewall.auto-attack-mode.update', $project), [
            'enabled' => true,
            'request_rate_threshold' => 0,
        ])
        ->assertSessionHasErrors(['request_rate_threshold', 'quiet_window_minutes']);
});

test('the auto attack mode page shows the current state and history', function () {
    $this->zone->level = 'under_attack';
    $project = autoAttackProject(firewallSettings: autoEnabledState(3));
    AttackModeEvent::factory()->automatic()->create(['project_id' => $project->id, 'reason' => 'Traffic spike']);

    $this->actingAs(User::first())
        ->get(autoAttackRoute('firewall.auto-attack-mode', $project))
        ->assertInertia(fn (Assert $page) => $page
            ->where('isConfigured', true)
            ->where('config.enabled', true)
            ->where('state.attack_mode', true)
            ->where('state.source', 'automatic')
            ->has('events', 1)
            ->where('events.0.reason', 'Traffic spike')
        );
});

test('an origin failing at the usual request rate enables attack mode without a baseline spike', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 1000);
    failingOrigin($this->zone, [1, 2]);

    runAutoAttackMode();

    $state = attackState($project);

    expect($this->zone->level)->toBe('under_attack')
        ->and($state['attack_mode_state']['reason'])->toContain('80% of requests without a response')
        ->and($state['attack_mode_state']['metrics']['origin_failure_rate'])->toEqual(80);
});

test('origin failures below the threshold or for too few minutes do not enable attack mode', function (array $minutesAgo, float $failedShare, int $requests) {
    autoAttackProject();
    $this->zone->withBaseline(120, 1000);
    failingOrigin($this->zone, $minutesAgo, $requests, $failedShare);

    runAutoAttackMode();

    expect($this->zone->level)->toBe('high')
        ->and($this->zone->patches)->toBe(0);
})->with([
    'below the failure threshold' => [[1, 2, 3], 0.15, 1000],
    'fewer consecutive minutes' => [[1], 0.8, 1000],
    'below the request rate threshold' => [[1, 2, 3], 1.0, 250],
]);

test('an origin failure bypasses the re-enable cooldown after an automatic disable', function () {
    $project = autoAttackProject(firewallSettings: [
        'attack_mode' => false,
        'attack_mode_state' => ['source' => AttackModeEvent::SOURCE_AUTOMATIC, 'auto_disabled_at' => now()->subMinutes(2)->toIso8601String()],
    ]);
    $this->zone->withBaseline(120, 1000);
    failingOrigin($this->zone, [1, 2, 3]);

    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and(attackState($project)['attack_mode_state']['source'])->toBe('automatic');
});

test('an origin failure during the manual cooldown is suppressed and alerted once', function () {
    $project = autoAttackProject(firewallSettings: [
        'attack_mode' => false,
        'attack_mode_state' => ['source' => AttackModeEvent::SOURCE_MANUAL, 'manual_disabled_at' => now()->subMinutes(5)->toIso8601String()],
    ]);
    $rule = $project->alertRules()->create(['name' => 'Attack', 'event_type' => 'attack_mode', 'is_enabled' => true, 'settings' => ['throttle_period' => 0]]);
    $rule->integrations()->attach(Integration::create([
        'project_id' => $project->id, 'type' => 'webhook', 'name' => 'Hook', 'data' => ['url' => 'https://example.test/hook'], 'is_enabled' => true,
    ])->id);
    $this->zone->withBaseline(120, 1000);
    failingOrigin($this->zone, [1, 2, 3]);

    runAutoAttackMode();
    $this->travel(1)->minutes();
    failingOrigin($this->zone, [1, 2, 3]);
    runAutoAttackMode();

    expect($this->zone->level)->toBe('high')
        ->and($project->attackModeEvents()->pluck('action')->all())->toBe(['suppressed']);

    expect(collect(Http::recorded())->filter(fn (array $pair) => str_contains($pair[0]->url(), 'example.test/hook')))->toHaveCount(1);
    Http::assertSent(fn (Request $request) => $request->url() === 'https://example.test/hook'
        && str_contains(json_encode($request->data()), 'Under Attack Mode not enabled')
        && str_contains(json_encode($request->data()), 'disabled manually less than 30 minutes ago'));
});

test('an automatic mode stays on while the origin keeps failing requests', function () {
    $this->zone->level = 'under_attack';
    autoAttackProject(firewallSettings: autoEnabledState(60));
    $this->zone->withBaseline(120, 1000);

    foreach (range(1, 15) as $ago) {
        $this->zone->requests[minuteKey($ago)] = 500;
    }

    $this->zone->failed[minuteKey(1)] = 50;

    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack');
});

test('a slow origin enables attack mode before it stops answering', function () {
    $project = autoAttackProject();
    $this->zone->withBaseline(120, 1000);

    foreach ([1, 2] as $ago) {
        $this->zone->requests[minuteKey($ago)] = 1500;
        $this->zone->latency[minuteKey($ago)] = 21000;
    }

    runAutoAttackMode();

    $state = attackState($project);

    expect($this->zone->level)->toBe('under_attack')
        ->and($state['attack_mode_state']['reason'])->toBe('The origin took 21s to answer 5% of requests (p95), at least 15s for 2 consecutive minutes.')
        ->and($state['attack_mode_state']['metrics']['origin_latency_ms'])->toBe(21000);
});

test('a slow origin bypasses the re-enable cooldown after an automatic disable', function () {
    $project = autoAttackProject(firewallSettings: [
        'attack_mode' => false,
        'attack_mode_state' => ['source' => AttackModeEvent::SOURCE_AUTOMATIC, 'auto_disabled_at' => now()->subMinutes(2)->toIso8601String()],
    ]);
    $this->zone->withBaseline(120, 1000);

    foreach ([1, 2] as $ago) {
        $this->zone->requests[minuteKey($ago)] = 1000;
        $this->zone->latency[minuteKey($ago)] = 30000;
    }

    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and(attackState($project)['attack_mode_state']['source'])->toBe('automatic');
});

test('a briefly or mildly slow origin does not enable attack mode', function (array $latency, int $requests) {
    autoAttackProject();
    $this->zone->withBaseline(120, 1000);

    foreach ($latency as $ago => $ms) {
        $this->zone->requests[minuteKey($ago)] = $requests;
        $this->zone->latency[minuteKey($ago)] = $ms;
    }

    runAutoAttackMode();

    expect($this->zone->level)->toBe('high')
        ->and($this->zone->patches)->toBe(0);
})->with([
    'below the response time threshold' => [[1 => 9000, 2 => 9000], 1500],
    'a single slow minute' => [[1 => 30000, 2 => 800], 1500],
    'below the request rate threshold' => [[1 => 30000, 2 => 30000], 200],
]);

test('a slow origin keeps an automatic mode active', function () {
    $this->zone->level = 'under_attack';
    autoAttackProject(firewallSettings: autoEnabledState(60));
    $this->zone->withBaseline(120, 1000);

    foreach (range(1, 15) as $ago) {
        $this->zone->requests[minuteKey($ago)] = 500;
    }

    $this->zone->latency[minuteKey(1)] = 20000;

    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack');
});

test('zones without the origin response time are evaluated without it', function () {
    $project = autoAttackProject();
    $this->zone->latencyDenied = true;
    $this->zone->withBaseline(120, 1000);
    failingOrigin($this->zone, [1, 2]);

    runAutoAttackMode();
    $this->travel(1)->minutes();
    runAutoAttackMode();

    expect($this->zone->level)->toBe('under_attack')
        ->and($this->zone->deniedQueries)->toBe(1)
        ->and($project->attackModeEvents()->sole()->action)->toBe('enabled');
});
