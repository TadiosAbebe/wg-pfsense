/** What the portal's pfSense user may do, and nothing else. */
export const PRIVILEGES: [path: string, method: string][] = [
  ["/system/version", "GET"], ["/system/restapi/settings", "GET"], ["/interfaces", "GET"], ["/firewall/aliases", "GET"], ["/firewall/rules", "GET"], ["/firewall/apply", "GET"],
  ["/vpn/wireguard/settings", "GET"], ["/vpn/wireguard/tunnels", "GET"], ["/vpn/wireguard/peers", "GET"], ["/vpn/wireguard/apply", "GET"], ["/status/wireguard/tunnels", "GET"],
  ["/vpn/wireguard/tunnel", "POST"], ["/vpn/wireguard/peer", "POST"], ["/vpn/wireguard/apply", "POST"], ["/firewall/rule", "POST"], ["/firewall/alias", "POST"], ["/firewall/apply", "POST"],
  ["/vpn/wireguard/settings", "PATCH"], ["/vpn/wireguard/tunnel", "PATCH"], ["/vpn/wireguard/peer", "PATCH"], ["/firewall/rule", "PATCH"], ["/firewall/alias", "PATCH"],
  ["/vpn/wireguard/tunnel", "DELETE"], ["/vpn/wireguard/peer", "DELETE"], ["/firewall/rule", "DELETE"], ["/firewall/alias", "DELETE"],
];
/** The REST API package's internal name for a privilege. */
const privilegeId = ([path, method]: [string, string]) => `api/v2${path}/${method.toLowerCase()}`.replace(/[/_]/g, "-");

interface Values { id: string; host: string; keyHash: string }
export const setupScript = (o: Values) => build(o, "prepares this pfSense for", ["install", "configure"], SETUP);
/** Takes back what the setup script did, except the two packages. */
export const undoScript = (o: Values) => build(o, "undoes the portal setup on", ["undo"], UNDO);

/** Values are checked here because they are written into code that runs as root. */
function build(o: Values, purpose: string, steps: string[], body: string): string {
  if (!/^[a-z0-9-]{1,40}$/.test(o.id) || !/^[A-Za-z0-9.:-]{1,253}$/.test(o.host) || !/^[0-9a-f]{64}$/.test(o.keyHash)) throw new Error("Unsafe value for the setup script");
  return `${HEAD}\n\n${body}`.replace("@PURPOSE@", purpose).replace("@STEPS@", steps.map((x) => `'${x}'`).join(", ")).replaceAll("@ID@", o.id).replaceAll("@HOST@", o.host).replace("@HASH@", o.keyHash)
    .replace("@PRIVILEGES@", PRIVILEGES.map((p) => `  '${privilegeId(p)}',`).join("\n"));
}

// pfSense's Command Prompt adds the opening tag and loads config.inc and functions.inc before this text.
// Installing the REST API restarts the web interface, which can cut the page off, so the work runs in the
// background from a copy in /root and every step can be repeated.
const HEAD = String.raw`// WireGuard portal: @PURPOSE@ https://@HOST@
// Paste into Diagnostics > Command Prompt > Execute PHP Commands. Safe to run again.
// It contains no secrets: the portal keeps the API key and sends only its hash.

const WGP_ID = '@ID@';
const WGP_HOST = '@HOST@';
const WGP_KEY_HASH = '@HASH@';
const WGP_STEPS = [@STEPS@];
const WGP_USER = 'wg-portal';
const WGP_CA_NAME = 'WireGuard portal CA';
const WGP_RECORD = 'installedpackages/wgportal'; // what setup changed, so that it can be undone
const WGP_FILE = '/root/wg-portal-setup.php';
const WGP_LOG = '/root/wg-portal-setup.log';
const WGP_MANAGE = '/usr/local/pkg/RESTAPI/.resources/scripts/manage.php';
const WGP_PRIVILEGES = [
@PRIVILEGES@
];

function wgp_say($text) { echo $text . "\n"; }
function wgp_stop($text) { echo "\nSTOPPED: " . $text . "\n"; exit(1); }
function wgp_installed($package) { exec('/usr/local/sbin/pkg-static info -e ' . escapeshellarg($package), $out, $code); return $code === 0; }
function wgp_find($path, $refid) {
  foreach (config_get_path($path, []) as $item) if (is_array($item) && ($item['refid'] ?? null) === $refid) return $item;
  return null;
}
function wgp_x509($item) { return openssl_x509_parse(base64_decode($item['crt'] ?? '')) ?: []; }
function wgp_self_signed($x) { return ($x['subject'] ?? 0) === ($x['issuer'] ?? 1); }
function wgp_names($x) { return array_filter(array_map('trim', explode(',', $x['extensions']['subjectAltName'] ?? ''))); }

// Does this certificate list the address the portal uses?
function wgp_covers($x) {
  $ip = @inet_pton(WGP_HOST);
  foreach (wgp_names($x) as $name) {
    [$type, $value] = explode(':', $name, 2) + ['', ''];
    if ($ip !== false) { if ($type === 'IP Address' && @inet_pton($value) === $ip) return true; }
    elseif ($type === 'DNS' && strcasecmp($value, WGP_HOST) === 0) return true;
    elseif ($type === 'DNS' && str_starts_with($value, '*.') && strcasecmp(substr($value, 1), (string) strstr(WGP_HOST, '.')) === 0) return true;
  }
  return false;
}

// Returns the current certificate if it can stay, or null if a new one is needed. Never replaces one that somebody else's CA signed.
function wgp_usable_cert() {
  $cert = wgp_find('cert', config_get_path('system/webgui/ssl-certref'));
  if (!$cert) return null;
  $x = wgp_x509($cert);
  $left = ($x['validTo_time_t'] ?? 0) - time();
  $ca = empty($cert['caref']) ? null : wgp_find('ca', $cert['caref']);
  $replaceable = wgp_self_signed($x) || ($ca['descr'] ?? '') === WGP_CA_NAME;
  if (wgp_covers($x) && $left > ($replaceable ? 30 * 86400 : 0)) return $cert;
  if ($replaceable) return null;
  wgp_stop("The web interface uses a certificate that was not made by pfSense or this script, so it was left alone.\n"
    . ($left <= 0 ? "It has expired. Renew it, then run this again.\n" : '')
    . 'It is valid for: ' . (implode(', ', wgp_names($x)) ?: 'no names') . "\nUse one of those as the pfSense address in the portal, or add " . WGP_HOST . ' to the certificate.');
}

// The CA the portal must trust, or null when it is a public one.
function wgp_ca_pem($cert) {
  for ($i = 0; $i < 10 && $cert; $i++) {
    if (wgp_self_signed(wgp_x509($cert))) return base64_decode($cert['crt']);
    $cert = empty($cert['caref']) ? null : wgp_find('ca', $cert['caref']);
  }
  return null;
}

function wgp_record() { return json_decode(base64_decode(config_get_path(WGP_RECORD . '/record', '')), true) ?: []; }
function wgp_package() {
  foreach (config_get_path('installedpackages/package', []) as $i => $p) if (($p['name'] ?? '') === 'RESTAPI') return $i;
  return null;
}

$mode = $argv[1] ?? 'start';

// ---- started from the web page: run in the background and show the log ----
if ($mode === 'start') {
  $lock = fopen(WGP_FILE . '.lock', 'ce');
  if (flock($lock, LOCK_EX | LOCK_NB)) {
    if (!copy(__FILE__, WGP_FILE)) wgp_stop('Could not write to /root.');
    chmod(WGP_FILE, 0600);
    file_put_contents(WGP_LOG, '');
    flock($lock, LOCK_UN);
    exec('nohup /usr/local/bin/php -f ' . WGP_FILE . ' run > ' . WGP_LOG . ' 2>&1 < /dev/null &');
  } else wgp_say("Setup is already running. Waiting for it.\n");
  fclose($lock);
  for ($i = 0; $i < 480; $i++) {
    usleep(500000);
    $text = (string) file_get_contents(WGP_LOG);
    if (str_contains($text, "\nFinished.") || str_contains($text, "\nNot finished.")) { echo $text; exit; }
  }
  echo $text . "\nStill working. Run this again in a minute to see the result.\n";
  exit;
}

if ($mode === 'run') {
  $lock = fopen(WGP_FILE . '.lock', 'ce');
  if (!flock($lock, LOCK_EX | LOCK_NB)) exit;
  // Separate processes, so the second one reads the configuration the packages have written.
  $code = 0;
  foreach (WGP_STEPS as $step) if ($code === 0) passthru('/usr/local/bin/php -f ' . WGP_FILE . ' ' . $step . ' 2>&1', $code);
  echo $code === 0 || $code === 3 ? "\nFinished.\n" : "\nNot finished. Fix the problem above and run this again; finished steps are skipped.\n";
  if ($code === 3) { sleep(5); exec('/etc/rc.restart_webgui > /dev/null 2>&1'); }
  if (WGP_STEPS === ['undo'] && ($code === 0 || $code === 3)) {
    sleep(5); // let the page read the result first
    foreach (['', '.fresh', '.lock'] as $end) @unlink(WGP_FILE . $end);
    @unlink(WGP_LOG);
  }
  exit;
}`;

const SETUP = String.raw`$version = explode('-', trim((string) file_get_contents('/etc/version')))[0];

if ($mode === 'install') {
  wgp_say('pfSense ' . $version);
  if (config_get_path('system/webgui/protocol') !== 'https') wgp_stop('The web interface uses HTTP. Choose HTTPS under System > Advanced > Admin Access, then run this again.');
  wgp_usable_cert(); // stops here, before anything changes, if the certificate is in the way

  if (wgp_installed('pfSense-pkg-WireGuard')) wgp_say('WireGuard: already installed, skipped');
  else {
    wgp_say('WireGuard: installing');
    passthru('/usr/local/sbin/pfSense-upgrade -y -i pfSense-pkg-WireGuard 2>&1');
    if (!wgp_installed('pfSense-pkg-WireGuard')) wgp_stop('WireGuard could not be installed. Try System > Package Manager.');
    wgp_say('WireGuard: installed');
  }

  if (wgp_installed('pfSense-pkg-RESTAPI')) wgp_say('REST API: already installed, skipped');
  else {
    wgp_say('REST API: installing the build for ' . $version);
    $kept = is_file('/usr/local/share/pfSense-pkg-RESTAPI/backup.json');
    passthru('/usr/local/sbin/pkg-static add ' . escapeshellarg('https://github.com/pfrest/pfSense-pkg-RESTAPI/releases/latest/download/pfSense-' . $version . '-pkg-RESTAPI.pkg') . ' 2>&1');
    if (!wgp_installed('pfSense-pkg-RESTAPI')) wgp_stop('The REST API package could not be installed. There may be no build for pfSense ' . $version . ' yet: https://github.com/pfrest/pfSense-pkg-RESTAPI/releases');
    if (!$kept) touch(WGP_FILE . '.fresh');
    wgp_say('REST API: installed');
  }
  exit(0);
}

if ($mode !== 'configure') wgp_stop('Unknown step.');
foreach (['auth.inc', 'certs.inc'] as $file) require_once($file);
$changed = false;
$restart = false;

// ---- REST API settings and key ----
$record = wgp_record(); // the first run's answers win: later runs would only see this script's own work
$pkg = wgp_package();
if ($pkg === null) wgp_stop('pfSense does not list the REST API package. Reinstall it, then run this again.');
$conf = config_get_path("installedpackages/package/{$pkg}/conf", []);
if (!is_array($conf)) $conf = [];
$before = $conf;
$methods = array_filter(explode(',', $conf['auth_methods'] ?? ''));
if (is_file(WGP_FILE . '.fresh')) $methods = ['KeyAuth']; // new install: do not leave password sign-in to the API on
elseif (!in_array('KeyAuth', $methods, true)) $methods[] = 'KeyAuth';
if (!isset($record['key_auth'])) $record['key_auth'] = !is_file(WGP_FILE . '.fresh') && !in_array('KeyAuth', explode(',', $before['auth_methods'] ?? ''), true) ? 'added' : 'kept';
if (!isset($record['keep_backup'])) $record['keep_backup'] = $before['keep_backup'] ?? 'enabled';
$conf['auth_methods'] = implode(',', $methods);
$conf['keep_backup'] = 'enabled';
if (!is_array($conf['keys'] ?? null)) $conf['keys'] = [];
if (!is_array($conf['keys']['key'] ?? null)) $conf['keys']['key'] = [];
if (!in_array(WGP_KEY_HASH, array_column($conf['keys']['key'], 'hash'), true)) {
  $conf['keys']['key'][] = ['username' => WGP_USER, 'length_bytes' => '32', 'hash_algo' => 'sha256', 'descr' => 'WireGuard portal', 'hash' => WGP_KEY_HASH];
  wgp_say('API key: added');
} else wgp_say('API key: already there, skipped');
if ($conf !== $before) { config_set_path("installedpackages/package/{$pkg}/conf", $conf); $changed = true; }
if (($conf['enabled'] ?? 'enabled') !== 'enabled') wgp_say('WARNING: the REST API is turned off under System > REST API. The portal needs it on.');
if (($conf['read_only'] ?? '') === 'enabled') wgp_say('WARNING: the REST API is in Read Only mode. The portal cannot make changes until you turn that off.');

// ---- user ----
$known = json_decode((string) @file_get_contents('/usr/local/pkg/RESTAPI/.resources/cache/PrivilegesCache.json'), true);
if ($known && ($missing = array_diff(WGP_PRIVILEGES, array_keys($known)))) wgp_stop('This REST API version does not offer: ' . implode(', ', $missing) . '. Update the package.');
$users = config_get_path('system/user', []);
$at = null;
foreach ($users as $i => $u) if (($u['name'] ?? '') === WGP_USER) $at = $i;
$user = null;
if ($at === null) {
  $uid = max(2000, (int) config_get_path('system/nextuid', 2000), ...array_map(fn($u) => (int) ($u['uid'] ?? 0) + 1, array_values($users)));
  // Nobody knows this password; the user only owns the API key.
  $user = ['scope' => 'user', 'descr' => 'WireGuard portal', 'name' => WGP_USER, 'uid' => (string) $uid, 'bcrypt-hash' => password_hash(bin2hex(random_bytes(32)), PASSWORD_BCRYPT), 'priv' => WGP_PRIVILEGES];
  $users[] = $user;
  $record['user'] = 'created';
  config_set_path('system/nextuid', (string) ($uid + 1));
  wgp_say('User ' . WGP_USER . ': created');
} else {
  if (isset($users[$at]['disabled'])) wgp_stop('The user ' . WGP_USER . ' is disabled. Enable it under System > User Manager, then run this again.');
  $have = is_array($users[$at]['priv'] ?? null) ? $users[$at]['priv'] : [];
  $add = array_values(array_diff(WGP_PRIVILEGES, $have));
  if ($add) { $users[$at]['priv'] = array_merge($have, $add); $record['privileges'] = array_values(array_unique(array_merge($record['privileges'] ?? [], $add))); $user = $users[$at]; }
  wgp_say('User ' . WGP_USER . ': already there, ' . ($add ? count($add) . ' privileges added' : 'skipped'));
}
if ($user) { config_set_path('system/user', $users); $changed = true; }

// ---- certificate ----
$cert = wgp_usable_cert();
if ($cert) wgp_say('Certificate: already lists ' . WGP_HOST . ', skipped');
else {
  $old = wgp_find('cert', config_get_path('system/webgui/ssl-certref'));
  $ca = null;
  foreach (config_get_path('ca', []) as $c) if (($c['descr'] ?? '') === WGP_CA_NAME && !empty($c['prv']) && (wgp_x509($c)['validTo_time_t'] ?? 0) > time() + 825 * 86400) $ca = $c;
  if (!$ca) {
    $ca = ['refid' => uniqid(), 'descr' => WGP_CA_NAME];
    if (!ca_create($ca, 2048, 3650, ['commonName' => 'wg-portal-ca-' . $ca['refid']])) wgp_stop('Could not create the certificate authority: ' . openssl_error_string());
    $cas = config_get_path('ca', []);
    $cas[] = $ca;
    config_set_path('ca', $cas);
  }
  $names = [(@inet_pton(WGP_HOST) !== false ? 'IP:' : 'DNS:') . WGP_HOST];
  foreach ($old ? wgp_names(wgp_x509($old)) : [] as $name) $names[] = str_replace('IP Address:', 'IP:', $name);
  $cert = ['refid' => uniqid(), 'descr' => 'WireGuard portal: ' . WGP_HOST];
  if (!cert_create($cert, $ca['refid'], 2048, 825, ['commonName' => WGP_HOST, 'subjectAltName' => implode(',', array_unique($names))], 'server')) wgp_stop('Could not create the certificate: ' . openssl_error_string());
  if (!wgp_covers(wgp_x509($cert))) wgp_stop('The new certificate does not list ' . WGP_HOST . '. Nothing was saved.');
  if (!isset($record['old_cert'])) $record['old_cert'] = $old['refid'] ?? '';
  $certs = config_get_path('cert', []);
  $certs[] = $cert;
  config_set_path('cert', $certs);
  config_set_path('system/webgui/ssl-certref', $cert['refid']);
  $changed = $restart = true;
  wgp_say('Certificate: created for ' . WGP_HOST . '. The web interface restarts in a few seconds, and your browser may warn about the new certificate.');
}

// ---- save everything at once ----
if ($changed) {
  config_set_path(WGP_RECORD, ['record' => base64_encode(json_encode($record))]);
  $saved = write_config('WireGuard portal setup');
  if ($saved === false || $saved === -1) wgp_stop('pfSense could not save its configuration, so the key, user and certificate were not added.');
  if ($user) local_user_set($user);
  wgp_say('Saved. To undo, use Diagnostics > Backup & Restore > Config History.');
} else wgp_say('Nothing needed changing.');
exec('/usr/local/bin/php -f ' . WGP_MANAGE . ' backup 2>&1'); // keeps the key through pfSense updates
@unlink(WGP_FILE . '.fresh');

$code = json_encode(['id' => WGP_ID, 'ca' => wgp_ca_pem($cert)]);
wgp_say("\nCopy this connection code into the portal:\n\nWGP1." . rtrim(strtr(base64_encode($code), '+/', '-_'), '=') . '.END');
exit($restart ? 3 : 0);`;

const UNDO = String.raw`if ($mode !== 'undo') wgp_stop('Unknown step.');
foreach (['auth.inc', 'certs.inc', 'pkg-utils.inc'] as $file) require_once($file);
$record = wgp_record();
$changed = false;
$restart = false;
$ours = fn($k) => ($k['hash'] ?? '') === WGP_KEY_HASH && ($k['username'] ?? '') === WGP_USER && ($k['descr'] ?? '') === 'WireGuard portal';

// ---- API key ----
$pkg = wgp_package();
$conf = $pkg === null ? [] : config_get_path("installedpackages/package/{$pkg}/conf", []);
if (!is_array($conf)) $conf = [];
$keys = is_array($conf['keys'] ?? null) && is_array($conf['keys']['key'] ?? null) ? array_values($conf['keys']['key']) : [];
$left = array_values(array_filter($keys, fn($k) => !$ours($k)));
if (count($left) < count($keys)) { $conf['keys'] = $left ? ['key' => $left] : ''; $changed = true; wgp_say('API key: removed'); }
else wgp_say('API key: none from the setup script');
$shared = (bool) array_filter($left, fn($k) => ($k['username'] ?? '') === WGP_USER);
$gone = null;

if ($shared) {
  wgp_say('User, certificate and settings: kept, because ' . WGP_USER . ' has other API keys. If nothing uses them, delete them under System > REST API > Keys and run this again.');
} else {
  // ---- REST API settings ----
  $methods = array_filter(explode(',', $conf['auth_methods'] ?? ''));
  $others = array_values(array_diff($methods, ['KeyAuth']));
  if (($record['key_auth'] ?? '') === 'added' && !$left && $others && $others !== array_values($methods)) { $conf['auth_methods'] = implode(',', $others); $changed = true; wgp_say('REST API: key authentication turned off again'); }
  if ($conf && isset($record['keep_backup']) && $record['keep_backup'] !== ($conf['keep_backup'] ?? '')) { $conf['keep_backup'] = $record['keep_backup']; $changed = true; wgp_say('REST API: Keep Backup set back'); }

  // ---- user ----
  $users = config_get_path('system/user', []);
  $at = null;
  foreach ($users as $i => $u) if (($u['name'] ?? '') === WGP_USER) $at = $i;
  $made = ($record['user'] ?? '') === 'created' || (empty($record['privileges']) && $at !== null && ($users[$at]['descr'] ?? '') === 'WireGuard portal');
  if ($at === null) wgp_say('User ' . WGP_USER . ': not there');
  elseif ($made && ($users[$at]['scope'] ?? '') !== 'system') { $gone = $users[$at]; wgp_say('User ' . WGP_USER . ': removed'); }
  elseif (!empty($record['privileges'])) {
    $users[$at]['priv'] = array_values(array_diff($users[$at]['priv'] ?? [], $record['privileges']));
    config_set_path('system/user', $users);
    $changed = true;
    wgp_say('User ' . WGP_USER . ': existed before setup, so only the added privileges were removed');
  } else wgp_say('User ' . WGP_USER . ': not made by the setup script, kept');

  // ---- certificate ----
  $ca_ids = [];
  foreach (config_get_path('ca', []) as $c) if (($c['descr'] ?? '') === WGP_CA_NAME) $ca_ids[] = $c['refid'];
  $mine = fn($c) => in_array($c['caref'] ?? '', $ca_ids, true) && str_starts_with($c['descr'] ?? '', 'WireGuard portal: ');
  $current = wgp_find('cert', config_get_path('system/webgui/ssl-certref'));
  if ($current && $mine($current)) {
    $old = empty($record['old_cert']) ? null : wgp_find('cert', $record['old_cert']);
    if ($old && (wgp_x509($old)['validTo_time_t'] ?? 0) <= time()) $old = null;
    if (!$old) {
      $old = cert_create_selfsigned(); // pfSense's own default, as on a new install
      if (empty($old['refid'])) wgp_stop('Could not create a replacement certificate, so nothing was changed.');
    }
    config_set_path('system/webgui/ssl-certref', $old['refid']);
    $changed = $restart = true;
    wgp_say('Certificate: the web interface uses "' . ($old['descr'] ?? $old['refid']) . '" again. It restarts in a few seconds, and your browser may warn about the certificate.');
  }
  $certs = config_get_path('cert', []);
  $keep = array_values(array_filter($certs, fn($c) => !$mine($c) || cert_in_use($c['refid'])));
  if (count($keep) < count($certs)) { config_set_path('cert', $keep); $changed = true; wgp_say('Certificates: ' . (count($certs) - count($keep)) . ' removed'); }
  $cas = config_get_path('ca', []);
  $signs = array_merge(array_column($keep, 'caref'), array_column($cas, 'caref'));
  $keep_cas = array_values(array_filter($cas, fn($c) => !in_array($c['refid'], $ca_ids, true) || in_array($c['refid'], $signs, true) || ca_in_use($c['refid'])));
  if (count($keep_cas) < count($cas)) { config_set_path('ca', $keep_cas); $changed = true; wgp_say('Certificate authority: removed'); }
  if ($record) { config_del_path(WGP_RECORD); $changed = true; }
}

// ---- save everything at once ----
if ($changed || $gone) {
  if ($pkg !== null) config_set_path("installedpackages/package/{$pkg}/conf", $conf);
  if ($gone) {
    local_user_del($gone); // also takes the user out of any groups
    config_set_path('system/user', array_values(array_filter(config_get_path('system/user', []), fn($u) => ($u['name'] ?? '') !== WGP_USER)));
  }
  $saved = write_config('WireGuard portal setup undone');
  if ($saved === false || $saved === -1) wgp_stop('pfSense could not save its configuration.');
  // The package restores this file when it is reinstalled; the key must not come back with it.
  $file = '/usr/local/share/pfSense-pkg-RESTAPI/backup.json';
  $kept = is_file($file) ? json_decode((string) file_get_contents($file), true) : null;
  if (is_array($kept) && is_array($kept['keys']['key'] ?? null)) {
    $rest = array_values(array_filter($kept['keys']['key'], fn($k) => !$ours($k)));
    $kept['keys'] = $rest ? ['key' => $rest] : '';
    foreach (['auth_methods', 'keep_backup'] as $name) if (isset($conf[$name])) $kept[$name] = $conf[$name];
    file_put_contents($file, json_encode($kept));
  }
  wgp_say('Saved. The WireGuard and REST API packages, tunnels, peers and firewall rules were not touched.');
} else wgp_say('Nothing to undo.');
exit($restart ? 3 : 0);`;
