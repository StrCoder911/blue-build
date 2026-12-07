<?php
/**
 * Anonymous usage counts (owner 2026-12-07; public page /stats/, explained on /about/#privacy).
 *
 *   POST ?a=ev     {e, d}      a browser counts one event (src/stats.ts): +1 in the hour's counter and, per day,
 *                              in the country of the request. The address is looked up and forgotten; it is never
 *                              stored. (Rate limiting uses a keyed hash of it that changes every day, kept 24 h.)
 *   GET  ?a=stats  ?p=hour|day|month|year     the public numbers; small country counts are grouped
 *
 * Multiplayer numbers come only from what the server list already receives: each heartbeat updates the hour's and
 * day's highest number of servers online, players online and games running (gauges), plus servers registered.
 *
 * Tables: stat_h (hour, metric, value, n) and stat_d (day, metric, value, country, n), counts and gauges alike;
 * a gauge keeps the highest number seen. Hours are kept 180 days, days for good.
 */
declare(strict_types=1);

/** Events a browser may send, and the values each may carry. Anything else is refused. */
const EVENTS = [
  'pv' => '/^(game|about|videos|download|stats)$/',
  'src' => '/^[a-z0-9-]{1,40}(\.[a-z0-9-]{1,40}){1,4}$/',
  'sp_start' => '/^(easy|normal|hard):(agi|man):[2-4]$/',
  'sp_end' => '/^(win|loss|surrender|laststand-loss):(easy|normal|hard):(lt10|10-30|30-60|gt60)$/',
  'video' => '/^[a-z0-9-]{1,40}$/',
  'dl' => '/^(windows|linux)$/',
];
/** Gauges (the highest number in the hour or day), written by the heartbeat, never by browsers. */
const GAUGES = ['servers_online', 'players_online', 'games_running', 'servers_registered', 'version'];
const SMALL = 5; // public page: a country with fewer than this many counts in the period shows as "other"

function statTables(): void {
  static $done = false; if ($done) return; $done = true;
  $sqlite = db()->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite';
  $int = $sqlite ? 'INTEGER' : 'INT';
  db()->exec("CREATE TABLE IF NOT EXISTS stat_h (h $int NOT NULL, m VARCHAR(24) NOT NULL, v VARCHAR(64) NOT NULL, n $int NOT NULL, PRIMARY KEY (h, m, v))");
  db()->exec("CREATE TABLE IF NOT EXISTS stat_d (d $int NOT NULL, m VARCHAR(24) NOT NULL, v VARCHAR(64) NOT NULL, c CHAR(2) NOT NULL, n $int NOT NULL, PRIMARY KEY (d, m, v, c))");
}

/** Add $n to a counter, or (gauge) keep the larger number. */
function statPut(string $table, array $key, int $n, bool $gauge): void {
  statTables();
  $cols = array_keys($key);
  $sqlite = db()->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite';
  $ins = "INSERT INTO $table (" . implode(',', $cols) . ', n) VALUES (' . implode(',', array_fill(0, count($cols) + 1, '?')) . ')';
  $sql = $sqlite
    ? $ins . ' ON CONFLICT(' . implode(',', $cols) . ') DO UPDATE SET n = ' . ($gauge ? 'MAX(n, excluded.n)' : 'n + excluded.n')
    : $ins . ' ON DUPLICATE KEY UPDATE n = ' . ($gauge ? 'GREATEST(n, VALUES(n))' : 'n + VALUES(n)');
  db()->prepare($sql)->execute([...array_values($key), $n]);
}

function statCount(string $m, string $v, string $country, int $now): void {
  statPut('stat_h', ['h' => intdiv($now, 3600), 'm' => $m, 'v' => $v], 1, false);
  statPut('stat_d', ['d' => intdiv($now, 86400), 'm' => $m, 'v' => $v, 'c' => $country], 1, false);
}
function statGauge(string $m, string $v, int $n, int $now): void {
  statPut('stat_h', ['h' => intdiv($now, 3600), 'm' => $m, 'v' => $v], $n, true);
  statPut('stat_d', ['d' => intdiv($now, 86400), 'm' => $m, 'v' => $v, 'c' => ''], $n, true);
}

/** The country of an address from DB-IP's IP to Country Lite (geo/v4.bin, v6.bin); 'ZZ' when unknown. */
function country(string $ip): string {
  $bin = @inet_pton($ip);
  if ($bin === false) return 'ZZ';
  if (strlen($bin) === 16 && str_starts_with($bin, str_repeat("\0", 10) . "\xff\xff")) $bin = substr($bin, 12); // IPv4-mapped
  $size = strlen($bin);
  $f = @fopen(__DIR__ . '/geo/v' . ($size === 4 ? '4' : '6') . '.bin', 'rb');
  if (!$f) return 'ZZ';
  $rec = $size + 2;
  $lo = 0; $hi = intdiv((int)fstat($f)['size'], $rec) - 1; $cc = 'ZZ';
  while ($lo <= $hi) { // the last record whose start is <= the address
    $mid = intdiv($lo + $hi, 2);
    fseek($f, $mid * $rec);
    $r = (string)fread($f, $rec);
    if (strcmp(substr($r, 0, $size), $bin) <= 0) { $cc = substr($r, $size, 2); $lo = $mid + 1; } else $hi = $mid - 1;
  }
  fclose($f);
  return preg_match('/^[A-Z]{2}$/', $cc) ? $cc : 'ZZ';
}

/** POST ?a=ev: one anonymous event from a browser. */
function statEvent(array $b, int $now): void {
  global $cfg;
  header('Access-Control-Allow-Origin: *');
  $e = (string)($b['e'] ?? ''); $d = strtolower((string)($b['d'] ?? ''));
  if (!isset(EVENTS[$e]) || !preg_match(EVENTS[$e], $d)) out(400, ['error' => 'Bad event']);
  // a keyed hash of the address that changes daily, so the limit needs no address on record
  limit('ev|' . substr(hash_hmac('sha256', ip(), ($cfg['admin_key'] ?? '') . '|' . gmdate('Y-m-d', $now)), 0, 20), 240, 3600);
  statCount($e, $d, country(ip()), $now);
  if (random_int(1, 200) === 1) db()->prepare('DELETE FROM stat_h WHERE h < ?')->execute([intdiv($now, 3600) - 180 * 24]);
  out(200, ['ok' => true]);
}

/** After a heartbeat: the hour's and day's highest numbers from the server list. */
function statServers(int $now, int $onlineSecs): void {
  $q = db()->prepare('SELECT COUNT(*) AS s, COALESCE(SUM(players),0) AS p, COALESCE(SUM(games),0) AS g FROM servers WHERE last_seen > ? AND blocked = 0');
  $q->execute([$now - $onlineSecs]); $r = $q->fetch(PDO::FETCH_ASSOC);
  statGauge('servers_online', '', (int)$r['s'], $now);
  statGauge('players_online', '', (int)$r['p'], $now);
  statGauge('games_running', '', (int)$r['g'], $now);
  statGauge('servers_registered', '', (int)db()->query('SELECT COUNT(*) FROM servers WHERE blocked = 0')->fetchColumn(), $now);
  $v = db()->prepare("SELECT version, COUNT(*) AS n FROM servers WHERE last_seen > ? AND blocked = 0 AND version <> '' GROUP BY version");
  $v->execute([$now - $onlineSecs]);
  foreach ($v->fetchAll(PDO::FETCH_ASSOC) as $row) statGauge('version', (string)$row['version'], (int)$row['n'], $now);
}

/**
 * GET ?a=stats&p=hour|day|month|year: per metric and value, one number per period (counts summed, gauges the
 * highest), newest last; and countries for the whole range, with small ones grouped as "other".
 */
function statRead(string $p, int $now): void {
  header('Access-Control-Allow-Origin: *');
  header('Cache-Control: public, max-age=120');
  statTables();
  $span = ['hour' => 48, 'day' => 60, 'month' => 24, 'year' => 10][$p] ?? null;
  if ($span === null) out(400, ['error' => 'p must be hour, day, month or year']);
  // the periods, oldest first, as labels and as [from, to) in hours (hour) or days (the rest)
  $periods = [];
  if ($p === 'hour') { $h = intdiv($now, 3600); for ($i = $span - 1; $i >= 0; $i--) $periods[] = [gmdate('Y-m-d H:00', ($h - $i) * 3600), $h - $i, $h - $i + 1]; }
  elseif ($p === 'day') { $d = intdiv($now, 86400); for ($i = $span - 1; $i >= 0; $i--) $periods[] = [gmdate('Y-m-d', ($d - $i) * 86400), $d - $i, $d - $i + 1]; }
  else {
    $y = (int)gmdate('Y', $now); $mo = (int)gmdate('n', $now);
    for ($i = $span - 1; $i >= 0; $i--) {
      if ($p === 'month') { $t = gmmktime(0, 0, 0, $mo - $i, 1, $y); $t2 = gmmktime(0, 0, 0, $mo - $i + 1, 1, $y); $label = gmdate('Y-m', $t); }
      else { $t = gmmktime(0, 0, 0, 1, 1, $y - $i); $t2 = gmmktime(0, 0, 0, 1, 1, $y - $i + 1); $label = (string)($y - $i); }
      $periods[] = [$label, intdiv($t, 86400), intdiv($t2, 86400)];
    }
  }
  [$table, $col] = $p === 'hour' ? ['stat_h', 'h'] : ['stat_d', 'd'];
  $from = $periods[0][1]; $to = $periods[count($periods) - 1][2];
  $q = db()->prepare("SELECT $col AS t, m, v, SUM(n) AS n, MAX(n) AS x FROM $table WHERE $col >= ? AND $col < ? GROUP BY $col, m, v");
  $q->execute([$from, $to]);
  $series = [];
  foreach ($q->fetchAll(PDO::FETCH_ASSOC) as $r) {
    $t = (int)$r['t'];
    foreach ($periods as $k => [, $a, $b]) if ($t >= $a && $t < $b) break;
    $gauge = in_array($r['m'], GAUGES, true);
    $series[$r['m']][$r['v']] ??= array_fill(0, count($periods), 0);
    $cur = &$series[$r['m']][$r['v']][$k];
    $cur = $gauge ? max($cur, (int)$r['x']) : $cur + (int)$r['n'];
    unset($cur);
  }
  // countries over the whole range (days only: hours have none)
  $dFrom = $p === 'hour' ? intdiv($from * 3600, 86400) : $from; $dTo = $p === 'hour' ? intdiv($to * 3600 + 86399, 86400) : $to;
  $c = db()->prepare("SELECT m, c, SUM(n) AS n FROM stat_d WHERE d >= ? AND d < ? AND c <> '' GROUP BY m, c");
  $c->execute([$dFrom, $dTo]);
  $countries = [];
  foreach ($c->fetchAll(PDO::FETCH_ASSOC) as $r) {
    $cc = ((int)$r['n'] < SMALL || $r['c'] === 'ZZ') ? 'other' : $r['c'];
    $countries[$r['m']][$cc] = ($countries[$r['m']][$cc] ?? 0) + (int)$r['n'];
  }
  out(200, ['p' => $p, 'periods' => array_column($periods, 0), 'series' => $series, 'gauges' => GAUGES, 'countries' => $countries,
    'small' => SMALL, 'utc' => true, 'geo' => 'IP Geolocation by DB-IP (https://db-ip.com)']);
}
