<?php
declare(strict_types=1);

/* CLI only. settings.json is PUBLIC configuration; secret objects arrive only on
 * stdin. www inherits a root-opened descriptor 3 for that same public file, since
 * /root/fledglet remains 0700. Push proof receives the public artifact
 * metadata on descriptor 4. No combined credential document is written.
 * Define CLOUD_NEXTCLOUD_LIBRARY to test the pure functions without provisioning.
 * Interfaces checked against nextcloud/server stable35 (2026-10-14):
 * core/Command/Maintenance/Install.php, lib/private/Setup.php,
 * lib/private/Console/Application.php, lib/public/IAppConfig.php,
 * lib/private/AppConfig.php, lib/private/AppFramework/Http/Request.php.
 */

const CLOUD_APP = '/usr/local/www/nextcloud';
const CLOUD_SETTINGS = '/root/fledglet/settings.json';

// Only our fixed diagnostic codes are printable. Upstream errors can contain
// SQL, password verifiers or input values, even with exception arguments hidden.
final class CloudFailure extends RuntimeException {}

function cloudFail(int $code): never {
    throw new CloudFailure('', $code);
}

function cloudDiagnostic(Throwable $error): string {
    $messages = [
        10 => 'Invalid public configuration or phase input.',
        11 => 'Expected root database helper or www application helper.',
        12 => 'Selected Nextcloud code is missing, incomplete or different; inspect the prepare phase.',
        20 => 'Nextcloud initialization is uncertain. Inspect the retained jail, application data and database.',
        21 => 'Installed Nextcloud configuration or administrator does not match the requested installation.',
        22 => 'Nextcloud is in maintenance mode or needs an upgrade. Inspect the retained jail and database.',
        23 => 'The Nextcloud database or account already exists, or its credentials are invalid.',
        24 => 'Nextcloud CLI installation failed. Inspect PHP extensions, directory permissions and database availability. Initialization cannot be resumed.',
        25 => 'Selected Nextcloud app or service integration check failed; inspect the private phase log and configured services before retrying.',
        26 => 'Unable to connect to the database; check the private service/socket and credentials.',
        27 => 'Unable to write config.php; check for an existing file, directory permissions and available space.',
        28 => 'Nextcloud initialization requires no config.php or supplemental config, an empty database and an empty data directory. Check for existing data and ensure the directories can be read.',
        29 => 'Client Push artifact metadata or bytes did not match the verified FreeBSD asset.',
        30 => 'Nextcloud mimetype migrations remain pending after native repair. Publication is blocked; inspect the retained jail.',
        31 => 'SnappyMail public path configuration is incomplete, unsafe or changed; retain state for explicit configuration review. Partial state was not reset.',
        32 => 'HaRP registration conflicts with an existing name or default, or its new registration could not be confirmed.',
        33 => 'AppAPI could not confirm the registered HaRP daemon connection.',
        34 => 'Unable to inspect the Nextcloud database; check its availability and schema access.',
        35 => 'Talk signaling or TURN configuration is already stored. No integration settings were written.',
        36 => 'The selected default locale is not listed by the supplied Nextcloud release.',
    ];
    return $error instanceof CloudFailure
        ? ($messages[$error->getCode()] ?? 'Nextcloud helper failed.')
        : 'Nextcloud helper failed; inspect native services and the supplied application settings.';
}

function cloudDecode(string $input): array {
    if (strlen($input) > 65536) {
        cloudFail(10);
    }
    $config = json_decode($input, true, 32, JSON_THROW_ON_ERROR);
    if (!is_array($config) || array_is_list($config)) {
        cloudFail(10);
    }
    return $config;
}

function cloudRead($stream): array {
    $input = stream_get_contents($stream, 65537);
    if ($input === false) {
        cloudFail(10);
    }
    return cloudDecode($input);
}

function cloudString(mixed $value, int $min = 0, int $max = 1024): bool {
    return is_string($value) && strlen($value) >= $min && strlen($value) <= $max
        && !preg_match('/[\x00-\x1f\x7f]/', $value);
}

function cloudApps(mixed $selection): array {
    if (!is_array($selection) || !array_is_list($selection)) {
        cloudFail(10);
    }
    foreach ($selection as $id) {
        if (!is_string($id) || !preg_match('/\A[a-z][a-z0-9_]{0,63}\z/', $id)
            || in_array($id, ['none', 'notify_push', 'onlyoffice', 'eurooffice', 'richdocuments', 'richdocumentscode',
                'richdocumentscode_arm64', 'documentserver_community', 'app_api'], true)) {
            cloudFail(10);
        }
    }
    if (count(array_unique($selection)) !== count($selection)) {
        cloudFail(10);
    }
    return $selection;
}

// app:list's disabled entry describes code on disk, NOT completed installation.
// Require the separate native installed_version to match before enabling it.
function cloudOptionalAppState(string $id, mixed $list, string $installed, bool $bundled = false): string {
    if (!preg_match('/\A[a-z][a-z0-9_]{0,63}\z/', $id) || !is_array($list)
        || !is_array($list['enabled'] ?? null) || !is_array($list['disabled'] ?? null)) {
        cloudFail(10);
    }
    $installed = rtrim($installed, "\r\n");
    $enabled = array_key_exists($id, $list['enabled']);
    $disabled = array_key_exists($id, $list['disabled']);
    if ($enabled && !$disabled && cloudString($installed, 1, 128)
        && $list['enabled'][$id] === $installed) {
        return 'enabled';
    }
    if ($disabled && !$enabled && cloudString($installed, 1, 128)
        && $list['disabled'][$id] === $installed . ' (installed ' . $installed . ')') {
        return 'disabled';
    }
    // Verified bundled apps can ship disabled with no installed_version yet.
    if ($bundled && $disabled && !$enabled && $installed === ''
        && cloudString($list['disabled'][$id], 1, 128)
        && preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+\z/', $list['disabled'][$id])) {
        return 'bundled';
    }
    if (!$enabled && !$disabled && $installed === '') {
        return 'missing';
    }
    cloudFail(10); // Partial code/migration, stale inventory or ambiguous status.
}

function cloudValidate(array $c): array {
    $strings = ['public_hostname', 'public_url', 'nextcloud_ip', 'admin_username', 'db_name',
        'timezone', 'admin_email', 'tls_mode', 'acme_email', 'repository',
        'nextcloud_release', 'php_package', 'office_backend', 'default_phone_region', 'database', 'web_server'];
    $none = ($c['office_backend'] ?? null) === 'none';
    if (!$none) {
        $strings = array_merge($strings, ['storage_url', 'onlyoffice_ip']);
    }
    $budgets = ['php_memory_mb' => [1, 32768], 'php_children' => [$none ? 2 : 3, 512],
        'db_buffer_mb' => [128, 1048576], 'redis_memory_mb' => [32, 32768],
        'upload_max_mb' => [1, 1048576]];
    // Reject accidentally staged passwords and unexpected input fields.
    $keys = array_merge($strings, array_keys($budgets), ['proxy_networks', 'nextcloud_apps', 'external_storage']);
    if (array_diff(array_keys($c), array_merge($keys, ['talk', 'enable_harp', 'nextcloud_edition', 'default_locale']))
        || array_diff($keys, array_keys($c))) {
        cloudFail(10);
    }
    $apps = cloudApps($c['nextcloud_apps']);
    if (!is_bool($c['external_storage']) || $c['external_storage'] !== in_array('files_external', $apps, true)
        || (array_key_exists('enable_harp', $c) && !is_bool($c['enable_harp']))
        || (array_key_exists('nextcloud_edition', $c) && $c['nextcloud_edition'] !== 'enterprise')
        || !in_array($c['database'], ['mariadb', 'postgresql'], true)
        || !in_array($c['web_server'], ['apache', 'nginx'], true)
        || !in_array($c['office_backend'], ['none', 'onlyoffice', 'eurooffice', 'collabora'], true)) {
        cloudFail(10);
    }
    foreach ($strings as $key) {
        if (!cloudString($c[$key])) {
            cloudFail(10);
        }
    }
    if (strlen($c['public_hostname']) > 253 || !preg_match('/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\z/', $c['public_hostname'])
        || filter_var($c['public_hostname'], FILTER_VALIDATE_IP)) {
        cloudFail(10);
    }
    foreach ($none ? ['nextcloud_ip'] : ['nextcloud_ip', 'onlyoffice_ip'] as $key) {
        if (!filter_var($c[$key], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            cloudFail(10);
        }
    }
    if (!preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+\z/', $c['nextcloud_release'])
        || !preg_match('/\Aphp[0-9]+\z/', $c['php_package'])
        || ($c['default_phone_region'] !== '' && !preg_match('/\A[A-Z]{2}\z/', $c['default_phone_region']))
        || (array_key_exists('default_locale', $c) && (!is_string($c['default_locale'])
            || !preg_match('/\A[a-z]{2,3}(?:_[A-Z][a-z]{3})?(?:_(?:[A-Z]{2}|[0-9]{3}))?\z/', $c['default_locale'])))
        || (!$none && $c['nextcloud_ip'] === $c['onlyoffice_ip'])
        || !preg_match('/\A[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}\z/', $c['admin_username'])
        || $c['db_name'] !== 'nextcloud'
        || !in_array($c['timezone'], timezone_identifiers_list(DateTimeZone::ALL_WITH_BC), true)
        || !in_array($c['tls_mode'], ['acme', 'provided', 'external'], true)
        || !in_array($c['repository'], ['latest', 'quarterly'], true)) {
        cloudFail(10);
    }
    if (!preg_match('~\Ahttps://' . preg_quote($c['public_hostname'], '~') . '(?::([1-9][0-9]{0,4}))?/\z~', $c['public_url'], $url)
        || (isset($url[1]) && (int)$url[1] > 65535)) {
        cloudFail(10);
    }
    $storage = $c['tls_mode'] === 'external' ? 'http://' . $c['nextcloud_ip'] . '/'
        : 'https://' . $c['public_hostname'] . '/';
    if ((!$none && $c['storage_url'] !== $storage) || !is_array($c['proxy_networks']) || !array_is_list($c['proxy_networks'])
        || ($c['tls_mode'] === 'external') !== (count($c['proxy_networks']) > 0)) {
        cloudFail(10);
    }
    foreach ($c['proxy_networks'] as $network) {
        if (!is_string($network) || !preg_match('~\A([0-9.]+)/([1-9]|[12][0-9]|3[0-2])\z~', $network, $parts)
            || !filter_var($parts[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            cloudFail(10);
        }
        $mask = (0xffffffff << (32 - (int)$parts[2])) & 0xffffffff;
        if ((ip2long($parts[1]) & $mask) !== ip2long($parts[1])) {
            cloudFail(10);
        }
    }
    if (count(array_unique($c['proxy_networks'])) !== count($c['proxy_networks'])) {
        cloudFail(10);
    }
    foreach (['admin_email', 'acme_email'] as $key) {
        if ($key === 'acme_email' && $c['tls_mode'] !== 'acme' && $c[$key] === '') {
            continue;
        }
        if (!filter_var($c[$key], FILTER_VALIDATE_EMAIL)
            || !preg_match('/\A[A-Za-z0-9_.+%\-]+@[A-Za-z0-9.\-]+\z/', $c[$key])) {
            cloudFail(10);
        }
    }
    foreach ($budgets as $key => [$min, $max]) {
        if (!is_int($c[$key]) || $c[$key] < $min || $c[$key] > $max) {
            cloudFail(10);
        }
    }
    cloudTalkSettings($c, $apps);
    return $c;
}

function cloudExact(array $value, array $keys): void {
    if (array_diff(array_keys($value), $keys) || array_diff($keys, array_keys($value))) {
        cloudFail(10);
    }
}

function cloudTalkSettings(array $c, array $apps): void {
    if (array_key_exists('talk', $c)) {
        if (!in_array('spreed', $apps, true)) { cloudFail(10); }
        if (!is_array($c['talk'])) { cloudFail(10); }
        cloudExact($c['talk'], ['signaling_url', 'turn_server']);
        if ($c['talk']['signaling_url'] !== $c['public_url'] . 'standalone-signaling/'
            || !is_string($c['talk']['turn_server'])
            || !preg_match('/\A([a-z0-9.-]+):([1-9][0-9]{0,4})\z/', $c['talk']['turn_server'], $m)
            || (int)$m[2] < 1024 || (int)$m[2] > 65535) { cloudFail(10); }
        if (preg_match('/\A[0-9.]+\z/', $m[1])) {
            // The advertised endpoint may be on the clients' LAN or VPN.
            if (!filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) { cloudFail(10); }
        } elseif (strlen($m[1]) > 253
            || !preg_match('/\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/', $m[1])) { cloudFail(10); }
    }
}

function cloudExternalObserved(array $c, object $manager, object $config): void {
    if (!($c['external_storage'] ?? false)) { return; }
    cloudObservedApp($manager, $config, 'files_external');
    // NC35 defines this as a lazy boolean, invisible to legacy IConfig reads.
    // Its lexicon defaults to false: require a stored key, not just that default.
    $appConfig = \OCP\Server::get(\OCP\IAppConfig::class);
    if (!$appConfig->hasKey('files_external', 'allow_user_mounting', null)
        || $appConfig->getValueBool('files_external', 'allow_user_mounting', true, true)) { cloudFail(25); }
}

function cloudExternalCheck(array $c): void {
    if (!($c['external_storage'] ?? false)) { cloudFail(10); }
    cloudInstalled($c);
    cloudBoot($c, 'external-storage-check');
    if (\OCP\Util::needUpgrade()) { cloudFail(22); }
    cloudExternalObserved($c, \OCP\Server::get(\OCP\App\IAppManager::class), \OCP\Server::get(\OCP\IConfig::class));
}

function cloudSecrets(array $input, string $phase): array {
    $keys = match ($phase) {
        'database' => ['db_password' => 12],
        'install' => ['admin_password' => 14, 'db_password' => 12],
        default => throw new CloudFailure('', 10),
    };
    if (array_diff(array_keys($input), array_keys($keys)) || array_diff(array_keys($keys), array_keys($input))) {
        cloudFail(10);
    }
    foreach ($keys as $key => $minimum) {
        if (!cloudString($input[$key], $minimum)) {
            cloudFail(10);
        }
    }
    return $input;
}

function cloudAuthority(array $c): string {
    return substr($c['public_url'], strlen('https://'), -1);
}

function cloudPrivateWopi(array $c): bool {
    return $c['office_backend'] === 'collabora' && $c['tls_mode'] === 'external';
}

function cloudTokens(array $c): array {
    // Synchronous office previews need a callback to fetch the source file.
    // Reserve capacity rather than letting previews consume every PHP slot.
    $none = $c['office_backend'] === 'none';
    $callbacks = $none ? 0 : ($c['php_children'] >= 4 ? 2 : 1);
    $children = $c['php_children'] - $callbacks;
    $spare = max(1, intdiv($children, 4));
    $tls = $c['tls_mode'] === 'acme'
        ? '/usr/local/etc/letsencrypt/live/' . $c['public_hostname'] : '/usr/local/etc/cloud-tls';
    return [
        'PUBLIC_HOSTNAME' => $c['public_hostname'], 'PUBLIC_AUTHORITY' => cloudAuthority($c),
        'ADMIN_EMAIL' => $c['admin_email'], 'TIMEZONE' => $c['timezone'],
        'NEXTCLOUD_IP' => $c['nextcloud_ip'],
        ...($none ? [] : ['ONLYOFFICE_IP' => $c['onlyoffice_ip']]),
        'HTTP_CLIENTS' => implode(' ', array_merge($c['proxy_networks'], $none ? [] : [$c['onlyoffice_ip']], [$c['nextcloud_ip'], '127.0.0.1'])),
        'PHP_MEMORY_MB' => $c['php_memory_mb'], 'PHP_CHILDREN' => $children, 'PHP_MIN_SPARE' => $spare,
        'PHP_START_SERVERS' => min($children, max(2, $spare)),
        'PHP_MAX_SPARE' => min($children, max(2, intdiv($children, 2))),
        ...($none ? [] : ['PHP_CALLBACK_CHILDREN' => $callbacks]),
        'DB_BUFFER_MB' => $c['db_buffer_mb'], 'DB_CONNECTIONS' => max(32, $c['php_children'] + 16),
        'REDIS_MEMORY_MB' => $c['redis_memory_mb'], 'UPLOAD_MAX_MB' => $c['upload_max_mb'],
        'POST_MAX_MB' => $c['upload_max_mb'] + 16,
        'TLS_CHAIN' => $tls . '/fullchain.pem', 'TLS_KEY' => $tls . '/privkey.pem',
        'TLS_MODULES' => $c['tls_mode'] === 'external' ? '# TLS terminates at the external HTTPS proxy.'
            : "LoadModule ssl_module libexec/apache24/mod_ssl.so\nLoadModule socache_shmcb_module libexec/apache24/mod_socache_shmcb.so\nSSLSessionCache \"shmcb:/var/run/ssl_scache(512000)\"\nSSLSessionCacheTimeout 300",
    ];
}

function cloudRender(string $template, array $c): string {
    // Host DNAT still targets 443. Internal same-origin TLS callbacks need the
    // saved public port on the private NC address, sharing this exact vhost.
    // Dedicated tokens occur only in direct-TLS templates, never HTTP templates.
    $port = parse_url($c['public_url'], PHP_URL_PORT) ?? 443;
    if ($c['tls_mode'] !== 'external' && $port !== 443) {
        $address = $c['nextcloud_ip'] . ':' . $port;
        $template = str_replace(['@@NATIVE_PRIVATE_TLS_LISTEN@@', '@@NATIVE_PRIVATE_TLS_ADDRESS@@'],
            ['Listen ' . $address . ' https', ' ' . $address], $template);
    } else {
        $template = str_replace(["@@NATIVE_PRIVATE_TLS_LISTEN@@\n", '@@NATIVE_PRIVATE_TLS_ADDRESS@@'], '', $template);
    }
    $tokens = cloudTokens($c);
    $none = $c['office_backend'] === 'none';
    $privateWopi = cloudPrivateWopi($c);
    if ($privateWopi) {
        $peer = $c['onlyoffice_ip'];
        $address = $c['nextcloud_ip'];
        $wopiMaps = <<<NGINX
    map \$remote_addr \$cloud_wopi_host {
        default \$http_host;
        $peer $address;
    }
    map \$remote_addr \$cloud_wopi_https {
        default on;
        $peer off;
    }
    map \$cloud_wopi_https \$cloud_wopi_scheme {
        default https;
        off http;
    }
    map \$cloud_wopi_https \$cloud_wopi_port {
        default $port;
        off 80;
    }

NGINX;
        $template = str_replace(['@@NGINX_PRIVATE_WOPI@@', '@@NGINX_WOPI_HOST@@', '@@APACHE_PRIVATE_WOPI@@'],
            [$wopiMaps, '    fastcgi_param HTTP_HOST         $cloud_wopi_host;',
                "            ProxyFCGISetEnvIf \"%{CONN_REMOTE_ADDR} == '$peer'\" HTTP_HOST \"$address\""], $template);
    } else {
        $template = str_replace(["@@NGINX_PRIVATE_WOPI@@\n", "@@NGINX_WOPI_HOST@@\n", "@@APACHE_PRIVATE_WOPI@@\n"], '', $template);
    }
    $peers = static fn (array $addresses): string => implode("\n", array_map(
        static fn (string $address): string => "        $address 1;", $addresses));
    $tokens += [
        'NGINX_REQUEST_SCHEME' => $privateWopi ? '$cloud_wopi_scheme' : 'https',
        'NGINX_REQUEST_HTTPS' => $privateWopi ? '$cloud_wopi_https' : 'on',
        'NGINX_REQUEST_PORT' => $privateWopi ? '$cloud_wopi_port' : $port,
        'NGINX_PRIVATE_TLS_LISTEN' => $c['tls_mode'] !== 'external' && $port !== 443
            ? '    listen ' . $c['nextcloud_ip'] . ':' . $port . ' ssl;' : '',
        'NGINX_EXTERNAL_PEERS' => $peers($c['proxy_networks']),
        'NGINX_HTTP_CLIENTS' => $peers(array_values(array_unique(array_merge(
            $c['proxy_networks'], $none ? [] : [$c['onlyoffice_ip']], [$c['nextcloud_ip'], '127.0.0.1'])))),
        'NGINX_OFFICE_POOL' => $none ? ''
            : '        ' . $c['onlyoffice_ip'] . ' unix:/var/run/php-fpm/office-callback.sock;',
    ];
    return preg_replace_callback('/@@([A-Z0-9_]+)@@/', static function (array $match) use ($tokens): string {
        if (!array_key_exists($match[1], $tokens)) {
            cloudFail(10);
        }
        return (string)$tokens[$match[1]];
    }, $template);
}

// Preserve packaged FPM defaults/comments, replacing only managed settings.
// PHP itself uses the production INI plus a separate late-loading drop-in.
function cloudPatchIni(string $base, string $overrides): string {
    $section = '';
    $managed = [];
    foreach (explode("\n", $overrides) as $line) {
        if (preg_match('/^\s*\[([^]]+)\]\s*$/', $line, $m)) {
            $section = $m[1];
        } elseif (preg_match('/^\s*([^;#][^=]*?)\s*=\s*(.*?)\s*$/', $line, $m)) {
            $managed[$section][trim($m[1])] = $m[2];
        }
    }
    $section = '';
    $result = [];
    $written = [];
    $sections = [];
    $flush = static function (string $name) use (&$result, &$written, $managed): void {
        foreach ($managed[$name] ?? [] as $key => $value) {
            if (!isset($written[$name][$key])) {
                $result[] = $key . ' = ' . $value;
                $written[$name][$key] = true;
            }
        }
    };
    foreach (explode("\n", rtrim($base)) as $line) {
        // FPM includes are parsed inline and can leave the active section in
        // an included pool. Emit missing global settings before that include,
        // never append them after it where FPM would interpret pool options.
        if (preg_match('/^\s*include\s*=/', $line)) {
            $flush($section);
        }
        if (preg_match('/^\s*\[([^]]+)\]\s*$/', $line, $m)) {
            $flush($section);
            $section = $m[1];
            $sections[$section] = true;
        } elseif (preg_match('/^\s*([^;#][^=]*?)\s*=/', $line, $m) && isset($managed[$section][trim($m[1])])) {
            $key = trim($m[1]);
            $line = isset($written[$section][$key]) ? '; fledglet duplicate: ' . $line
                : $key . ' = ' . $managed[$section][$key];
            $written[$section][$key] = true;
        }
        $result[] = $line;
    }
    $flush($section);
    foreach ($managed as $section => $values) {
        if ($section !== '' && !isset($sections[$section])) {
            $result[] = "\n; fledglet managed overrides\n[" . $section . ']';
            $flush($section);
        }
    }
    return implode("\n", $result) . "\n";
}

function cloudSystemConfig(array $c): array {
    $domains = array_values(array_unique([cloudAuthority($c), $c['public_hostname']]));
    $none = $c['office_backend'] === 'none';
    if (!$none && $c['tls_mode'] === 'external') {
        $domains[] = $c['nextcloud_ip']; // Direct office storage and callback URL.
    }
    $domains[] = '127.0.0.1:7868';
    return [
        'trusted_domains' => $domains,
        'trusted_proxies' => array_merge($c['tls_mode'] === 'external' ? $c['proxy_networks'] : [],
            ['127.0.0.1']),
        'forwarded_for_headers' => ['HTTP_X_FORWARDED_FOR'],
        'overwrite.cli.url' => $c['public_url'],
        'overwritehost' => cloudAuthority($c), 'overwriteprotocol' => 'https',
        // CODE signs its private callback URL, not the browser-facing authority.
        // Only its physical peer bypasses the public overwrite.
        ...(cloudPrivateWopi($c) ? ['overwritecondaddr' => '\A(?!' . preg_quote($c['onlyoffice_ip'], '/') . '\z)'] : []),
        'htaccess.RewriteBase' => '/', 'datadirectory' => '/var/nc-data',
        'tempdirectory' => '/var/nc-tmp/nextcloud',
        'apps_paths' => [
            ['path' => '/usr/local/www/nextcloud/apps', 'url' => '/apps', 'writable' => false],
            ['path' => '/usr/local/www/nextcloud/custom_apps', 'url' => '/custom_apps', 'writable' => true],
        ],
        'upgrade.disable-web' => true,
        'setup_create_db_user' => false,
        'configfilemode' => 0600,
        ...((cloudDatabaseType($c) === 'mysql') ? ['mysql.utf8mb4' => true] : []),
        'filelocking.enabled' => true, 'memcache.local' => '\\OC\\Memcache\\APCu',
        'memcache.distributed' => '\\OC\\Memcache\\Redis', 'memcache.locking' => '\\OC\\Memcache\\Redis',
        'redis' => ['host' => '/var/run/redis/private/nextcloud.sock', 'port' => 0, 'timeout' => 1.5],
        // ONLYOFFICE's connector can opt into private Docs URLs without
        // relaxing the system-wide Nextcloud HTTP client.
        ...($c['office_backend'] === 'onlyoffice' ? ['onlyoffice' => ['allow_local_address' => true]] : []),
        // Euro-Office 11.0.7 opts in on the connector's own HTTP requests.
        ...($c['office_backend'] === 'collabora' ? ['allow_local_remote_servers' => true] : []),
        // LAN WebDAV is administrator-only. Do not relax unrelated HTTP clients.
        ...($c['external_storage'] ? ['davstorage_allow_local_address' => true] : []),
        'maintenance_window_start' => 1,
        'log_type' => 'file', 'logfile' => '/var/log/nextcloud/nextcloud.log',
        'loglevel' => 2, 'logtimezone' => $c['timezone'], 'logdateformat' => 'Y-m-d H:i:s T',
        'log_rotate_size' => 104857600, 'debug' => false, 'profiler' => false,
        'mail_smtpmode' => 'null', // No SMTP relay was requested/verified.
        'mail_from_address' => 'cloud', 'mail_domain' => $c['public_hostname'],
        'default_timezone' => $c['timezone'],
        'serverid' => 0,
        ...($c['default_phone_region'] !== '' ? ['default_phone_region' => $c['default_phone_region']] : []),
        ...(isset($c['default_locale']) ? ['default_locale' => $c['default_locale']] : []),
    ];
}

function cloudWopiCallbackUrl(array $c): string {
    return cloudPrivateWopi($c) ? $c['storage_url'] : $c['public_url'];
}

function cloudDatabaseType(array $c): string {
    return ($c['database'] ?? 'mariadb') === 'postgresql' ? 'pgsql' : 'mysql';
}

function cloudPDO(array $c, ?string $password = null): PDO {
    try {
        $pg = cloudDatabaseType($c) === 'pgsql';
        $dsn = $pg
            ? ($password === null ? 'pgsql:host=/var/run/postgresql;port=5432;dbname=postgres'
                : 'pgsql:host=127.0.0.1;port=5432;dbname=nextcloud;sslmode=disable') . ';connect_timeout=5'
            : ($password === null ? 'mysql:unix_socket=/var/run/mysql/mysql.sock;charset=utf8mb4'
                : 'mysql:host=127.0.0.1;dbname=nextcloud;charset=utf8mb4');
        return new PDO($dsn, $password === null ? ($pg ? 'postgres' : 'root') : 'nextcloud', $password,
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false]);
    } catch (Throwable) {
        cloudFail(26);
    }
}

function cloudPostgresVerifier(string $password, string $salt): string {
    $salted = hash_pbkdf2('sha256', $password, $salt, 4096, 32, true);
    $client = hash_hmac('sha256', 'Client Key', $salted, true);
    $server = hash_hmac('sha256', 'Server Key', $salted, true);
    return 'SCRAM-SHA-256$4096:' . base64_encode($salt) . '$'
        . base64_encode(hash('sha256', $client, true)) . ':' . base64_encode($server);
}

function cloudCreatePostgres(PDO $db, string $password): void {
    if (!preg_match('/\A[a-f0-9]{64}\z/', $password)) { cloudFail(23); }
    if ($db->query("SELECT 1 FROM pg_roles WHERE rolname='nextcloud'")->fetchColumn() !== false
        || $db->query("SELECT 1 FROM pg_database WHERE datname='nextcloud'")->fetchColumn() !== false) {
        cloudFail(23);
    }
    $db->exec("SET log_statement='none'");
    $db->exec("SET log_min_error_statement='panic'");
    $verifier = $db->quote(cloudPostgresVerifier($password, random_bytes(16)));
    $db->exec("CREATE ROLE nextcloud LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD $verifier");
    $db->exec("CREATE DATABASE nextcloud OWNER nextcloud TEMPLATE template0 ENCODING 'UTF8'");
}

function cloudCreateMariaDB(PDO $db, string $password): void {
    if ($db->query("SELECT 1 FROM mysql.user WHERE User='nextcloud'")->fetchColumn() !== false) {
        cloudFail(23);
    }
    // Disable statement logging before credentials are sent to the server.
    $db->exec('SET SESSION sql_log_bin=0');
    $db->exec('SET SESSION sql_log_off=1');
    $db->exec('SET SESSION long_query_time=31536000');
    try {
        $db->exec('CREATE DATABASE `nextcloud` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin');
    } catch (PDOException $error) {
        if (($error->errorInfo[1] ?? null) === 1007) { cloudFail(23); }
        throw $error;
    }
    $verifier = '*' . strtoupper(sha1(sha1($password, true)));
    $db->exec("CREATE USER 'nextcloud'@'127.0.0.1' IDENTIFIED VIA mysql_native_password USING '$verifier'");
    $privileges = 'SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, INDEX, ALTER, REFERENCES, CREATE TEMPORARY TABLES, LOCK TABLES';
    $db->exec("GRANT $privileges ON `nextcloud`.* TO 'nextcloud'@'127.0.0.1'");
    $db->exec("ALTER USER 'root'@'localhost' IDENTIFIED VIA unix_socket");
    foreach ($db->query("SELECT User, Host FROM mysql.user WHERE User='' OR (User='root' AND Host <> 'localhost')")->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $db->exec('DROP USER IF EXISTS ' . $db->quote($row['User']) . '@' . $db->quote($row['Host']));
    }
}

function cloudDatabase(array $c, array $secret): void {
    if (cloudDatabaseType($c) === 'pgsql') {
        $postgres = posix_getpwnam('postgres');
        if ($postgres === false || posix_geteuid() !== $postgres['uid']) { cloudFail(11); }
        cloudCreatePostgres(cloudPDO($c), $secret['db_password']);
    } else {
        if (posix_geteuid() !== 0) { cloudFail(11); }
        cloudCreateMariaDB(cloudPDO($c), $secret['db_password']);
    }
    cloudPDO($c, $secret['db_password'])->query('SELECT 1');
}

function cloudWWW(): void {
    $www = posix_getpwnam('www');
    if ($www === false || posix_geteuid() !== $www['uid']) {
        cloudFail(11);
    }
}

function cloudSelectedCodeVersion(array $c, mixed $version): bool {
    return is_string($version) && preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\z/', $version)
        && implode('.', array_slice(explode('.', $version), 0, 3)) === $c['nextcloud_release'];
}

function cloudCode(array $c, string $path = CLOUD_APP): string {
    foreach (['version.php', 'occ', '.htaccess', 'lib/base.php', '3rdparty/autoload.php', 'core/signature.json'] as $file) {
        if (!is_file($path . '/' . $file) || is_link($path . '/' . $file)) {
            cloudFail(12);
        }
    }
    // Do not execute application code as root just to identify its version.
    $source = file_get_contents($path . '/version.php', false, null, 0, 65537);
    if ($source === false || strlen($source) > 65536
        || preg_match_all('~\$OC_VersionString\s*=\s*([\'"])([0-9]+\.[0-9]+\.[0-9]+)\1\s*;~', $source, $public, PREG_SET_ORDER) !== 1
        || $public[0][2] !== $c['nextcloud_release']) {
        cloudFail(12); // Internal build tuples alone cannot distinguish an RC.
    }
    if (preg_match_all('/\$OC_Version\s*=\s*(?:array\s*\(|\[)\s*([0-9]+)\s*,\s*([0-9]+)\s*,\s*([0-9]+)\s*,\s*([0-9]+)\s*(?:\)|\])\s*;/', $source, $matches, PREG_SET_ORDER) !== 1) {
        cloudFail(12);
    }
    $version = implode('.', array_slice($matches[0], 1));
    if (!cloudSelectedCodeVersion($c, $version)) {
        cloudFail(12);
    }
    if (isset($c['default_locale'])) {
        $locales = json_decode(file_get_contents($path . '/resources/locales.json') ?: '', true);
        if (!is_array($locales) || !in_array($c['default_locale'], array_column($locales, 'code'), true)) {
            cloudFail(36);
        }
    }
    return $version;
}

function cloudAppConfig(): array {
    cloudWWW();
    $file = CLOUD_APP . '/config/config.php';
    if (!file_exists($file)) {
        return [];
    }
    if (is_link($file) || !is_file($file) || glob(CLOUD_APP . '/config/*.config.php')) {
        cloudFail(21);
    }
    $CONFIG = [];
    try {
        require $file;
    } catch (Throwable) {
        cloudFail(20);
    }
    if (!is_array($CONFIG)) {
        cloudFail(21);
    }
    return $CONFIG;
}

function cloudDatabaseObjects(array $c, PDO $db): int {
    if (cloudDatabaseType($c) === 'mysql') {
        $sql = "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='nextcloud'";
    } else {
        // Treat unexpected objects as a dirty initialization, not only ordinary
        // tables. Ignore only the schemas/objects in a new template0-derived DB.
        $sql = "SELECT
            (SELECT count(*) FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema','pg_toast','public')
                AND nspname !~ '^pg_(toast_)?temp_[0-9]+$')
            + (SELECT count(*) FROM pg_depend WHERE refclassid='pg_namespace'::regclass AND refobjid='public'::regnamespace)
            + (SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace)
            + (SELECT count(*) FROM pg_proc WHERE pronamespace='public'::regnamespace)
            + (SELECT count(*) FROM pg_type WHERE typnamespace='public'::regnamespace)
            + (SELECT count(*) FROM pg_extension WHERE extname <> 'plpgsql')";
    }
    $result = $db->query($sql);
    $count = $result === false ? false : $result->fetchColumn();
    if (!(is_int($count) && $count >= 0) && !(is_string($count) && ctype_digit($count))) {
        cloudFail(34);
    }
    return (int)$count;
}

function cloudInstalled(array $c): void {
    $version = cloudCode($c);
    $app = cloudAppConfig();
    if (($app['installed'] ?? false) !== true || ($app['maintenance'] ?? false) !== false
        || ($app['version'] ?? '') !== $version) {
        cloudFail(22);
    }
    if (($app['dbname'] ?? '') !== 'nextcloud' || ($app['dbuser'] ?? '') !== 'nextcloud'
        || ($app['dbhost'] ?? '') !== '127.0.0.1' || ($app['dbtype'] ?? '') !== cloudDatabaseType($c)
        || (cloudDatabaseType($c) === 'pgsql' && !in_array($app['dbport'] ?? '', ['', '5432', 5432], true))
        || ($app['dbtableprefix'] ?? '') !== 'oc_' || ($app['datadirectory'] ?? '') !== '/var/nc-data'
        || ($app['overwrite.cli.url'] ?? '') !== $c['public_url']
        || !in_array(cloudAuthority($c), $app['trusted_domains'] ?? [], true)
        || !cloudString($app['instanceid'] ?? null, 1) || !cloudString($app['dbpassword'] ?? null, 1)
        || !is_file('/var/nc-data/.ncdata')) {
        cloudFail(21);
    }
    $db = cloudPDO($c, $app['dbpassword']);
    $admin = $db->prepare("SELECT COUNT(*) FROM oc_users u INNER JOIN oc_group_user g ON g.uid=u.uid WHERE u.uid=? AND g.gid='admin'");
    $admin->execute([$c['admin_username']]);
    if ((int)$admin->fetchColumn() !== 1
        || $db->query("SELECT configvalue FROM oc_appconfig WHERE appid='core' AND configkey='installedat'")->fetchColumn() === false) {
        cloudFail(21);
    }
}

function cloudRequirePristine(array $c, PDO $db, string $configDir, string $dataDir): void {
    if (is_link($configDir) || is_link($dataDir)) {
        cloudFail(28);
    }
    // Enumerate the directory entries without loading any config, including a
    // dangling config.php symlink or supplemental config on its own.
    $config = scandir($configDir);
    $data = scandir($dataDir);
    if ($config === false || $data === false || in_array('config.php', $config, true)
        || array_diff($data, ['.', '..', '.zfs'])) {
        cloudFail(28);
    }
    foreach ($config as $name) {
        if (str_ends_with($name, '.config.php')) {
            cloudFail(28);
        }
    }
    try {
        $objects = cloudDatabaseObjects($c, $db);
    } catch (PDOException) {
        cloudFail(34);
    }
    if ($objects !== 0) {
        cloudFail(28);
    }
}

function cloudBoot(array $c, string $command): void {
    cloudWWW();
    if (!chdir(CLOUD_APP)) {
        cloudFail(12);
    }
    // ConsoleEvent and profiler argv are credential-free, too.
    $GLOBALS['argv'] = $_SERVER['argv'] = [CLOUD_APP . '/occ', $command];
    $_SERVER['argc'] = 2;
    $_SERVER['SCRIPT_FILENAME'] = $_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = CLOUD_APP . '/occ';
    $_SERVER['HTTP_HOST'] = cloudAuthority($c);
    $_SERVER['SERVER_NAME'] = $c['public_hostname'];
    $_SERVER['HTTPS'] = 'on';
    define('OC_CONSOLE', 1);
    require CLOUD_APP . '/lib/versioncheck.php';
    require CLOUD_APP . '/lib/base.php';
    set_time_limit(0);
}

// This field belongs to the installed app's native configuration, not Apache.
// Only a pristine fresh data tree may bootstrap native defaults. Never reset
// missing/corrupt configuration in a tree containing any previous state.
function cloudSnappyMeta(string $file, bool $private = true): array {
    clearstatcache(true, $file);
    if (!str_starts_with($file, '/') || realpath($file) !== $file) { cloudFail(31); }
    for ($parent = dirname($file); ; $parent = dirname($parent)) {
        $s = @lstat($parent);
        if (!$s || ($s['mode'] & 0170000) !== 0040000 || !in_array($s['uid'], [0, posix_geteuid()], true)
            || (($s['mode'] & 0022) && !($s['uid'] === 0 && ($s['mode'] & 01000)))) { cloudFail(31); }
        if ($parent === '/') { break; }
    }
    $s = @lstat($file);
    if (!$s || ($s['mode'] & 0170000) !== 0100000 || $s['nlink'] !== 1
        || $s['size'] < 1 || $s['size'] > 262144
        || ($private ? ($s['uid'] !== posix_geteuid() || ($s['mode'] & 07777) !== 0600)
                     : (!in_array($s['uid'], [0, posix_geteuid()], true) || ($s['mode'] & 07022)))) { cloudFail(31); }
    return array_intersect_key($s, array_flip(['dev', 'ino', 'uid', 'gid', 'mode', 'nlink', 'size', 'mtime', 'ctime']));
}

function cloudSnappyRead(string $file, bool $private = true): array {
    $before = cloudSnappyMeta($file, $private);
    $stream = @fopen($file, 'rb');
    if ($stream === false) { cloudFail(31); }
    try {
        $opened = array_intersect_key(fstat($stream), $before);
        if ($opened !== $before) { cloudFail(31); }
        $bytes = stream_get_contents($stream, 262145);
        if (!is_string($bytes) || strlen($bytes) !== $before['size']
            || array_intersect_key(fstat($stream), $before) !== $before
            || cloudSnappyMeta($file, $private) !== $before) { cloudFail(31); }
        return [$bytes, $before];
    } finally { fclose($stream); }
}

function cloudSnappyParsed(string $bytes): array {
    $value = @parse_ini_string($bytes, true, INI_SCANNER_RAW);
    if (!is_array($value) || !is_array($value['webmail'] ?? null)
        || !is_string($value['webmail']['app_path'] ?? null)) { cloudFail(31); }
    return $value;
}

function cloudSnappyOrdered(array $value): array {
    foreach ($value as &$item) { if (is_array($item)) { $item = cloudSnappyOrdered($item); } }
    unset($item); ksort($value); return $value;
}

function cloudSnappyPristine(string $base, string $data): void {
    if ($data !== $base . '/appdata_snappymail/' || realpath($base) !== $base) { cloudFail(31); }
    for ($parent = $base; ; $parent = dirname($parent)) {
        $s = @lstat($parent);
        if (!$s || ($s['mode'] & 0170000) !== 0040000 || !in_array($s['uid'], [0, posix_geteuid()], true)
            || (($s['mode'] & 0022) && !($s['uid'] === 0 && ($s['mode'] & 01000)))) { cloudFail(31); }
        if ($parent === '/') { break; }
    }
    if (lstat($base)['uid'] !== posix_geteuid()) { cloudFail(31); }
    $root = rtrim($data, '/');
    clearstatcache(true, $root);
    if (@lstat($root) === false) {
        if (!is_readable($base) || !is_executable($base)) { cloudFail(31); }
        return; // The native engine, never this helper, creates its data directory.
    }
    $pending = [$root]; $count = 0;
    while ($pending) {
        $directory = array_pop($pending);
        $s = @lstat($directory);
        if (++$count > 64 || !$s || ($s['mode'] & 0170000) !== 0040000
            || $s['uid'] !== posix_geteuid() || ($s['mode'] & 07022)
            || realpath($directory) !== $directory) { cloudFail(31); }
        $stream = @opendir($directory);
        if ($stream === false) { cloudFail(31); }
        try {
            while (false !== ($name = readdir($stream))) {
                if ($name === '.' || $name === '..') { continue; }
                if ($count + count($pending) >= 64) { cloudFail(31); }
                $pending[] = $directory . '/' . $name; // Every entry must be a protected directory.
            }
        } finally { closedir($stream); }
    }
}

function cloudSnappyConfigure(string $file, string $canonical, callable $load, bool $initialize): void {
    if (!preg_match('~\A/(?:[A-Za-z0-9_.-]+/)+app/\z~', $canonical)
        || preg_match('~/(?:\.|\.\.)/~', $canonical)) { cloudFail(31); }
    // Fresh native defaults are the preservation baseline, not invented settings.
    $loaded = $initialize ? $load() : null;
    $initial = cloudSnappyRead($file);
    $before = cloudSnappyParsed($initial[0]);
    $current = $before['webmail']['app_path'];
    if ($current === $canonical) { return; } // No vendor Load, Set or Save.
    if ($current !== '') { cloudFail(31); }
    [$config, $version] = $loaded ?? $load();
    if (cloudSnappyRead($file) !== $initial || $config->Get('webmail', 'app_path') !== '') { cloudFail(31); }
    $config->Set('webmail', 'app_path', $canonical);
    if ($config->Get('webmail', 'app_path') !== $canonical || $config->Save() !== true) { cloudFail(31); }
    $after = cloudSnappyParsed(cloudSnappyRead($file)[0]);
    if ($after['webmail']['app_path'] !== $canonical) { cloudFail(31); }
    // Preserve private values in memory only; Save generates these two metadata keys.
    foreach (['current', 'saved'] as $key) {
        if (($before['version'][$key] ?? null) !== ($after['version'][$key] ?? null)) {
            $value = $after['version'][$key] ?? null;
            if ($key === 'current' ? $value !== $version
                : (!is_string($value) || DateTimeImmutable::createFromFormat(DATE_RFC2822, $value) === false)) { cloudFail(31); }
        }
        unset($before['version'][$key], $after['version'][$key]);
    }
    unset($before['webmail']['app_path'], $after['webmail']['app_path']);
    if (cloudSnappyOrdered($before) !== cloudSnappyOrdered($after)) { cloudFail(31); }
}

function cloudSnappyPath(array $c): void {
    if (!in_array('snappymail', $c['nextcloud_apps'], true)) { cloudFail(10); }
    cloudInstalled($c);
    cloudBoot($c, 'snappymail-configure');
    if (\OCP\Util::needUpgrade()) { cloudFail(22); }
    $manager = \OCP\Server::get(\OCP\App\IAppManager::class);
    cloudSnappyContext($manager);
}

function cloudSnappyContext(object $manager): void {
    if (!$manager->isEnabledForAnyone('snappymail')) { cloudFail(31); }
    $app = $manager->getAppPath('snappymail');
    $canonical = $manager->getAppWebPath('snappymail') . '/app/';
    cloudSnappyMeta($app . '/lib/Util/SnappyMailHelper.php', false);
    require_once $app . '/lib/Util/SnappyMailHelper.php';
    // The helper's data-directory accessor does not load the embedded engine.
    $data = \OCA\SnappyMail\Util\SnappyMailHelper::getAppDataFolder();
    cloudSnappyMeta($app . '/app/include.php', false);
    require_once $app . '/app/include.php';
    if (APP_DATA_FOLDER_PATH !== $data || defined('MULTIDOMAIN')
        || (defined('APP_CONFIGURATION_NAME') && APP_CONFIGURATION_NAME !== '')) { cloudFail(31); }
    $file = $data . '_data_/_default_/configs/application.ini';
    $initialize = !file_exists($file);
    if ($initialize) {
        cloudSnappyPristine(\OCA\SnappyMail\Util\SnappyMailHelper::getDataDirectory(), $data);
    }
    $index = cloudSnappyRead($app . '/app/index.php', false)[0];
    if (preg_match_all("~define\\(\\s*['\"]APP_VERSION['\"]\\s*,\\s*['\"]([^'\"\\r\\n]+)['\"]\\s*\\)~", $index, $matches) !== 1) { cloudFail(31); }
    $initialized = static function () use ($data, $matches): void {
        if (cloudSnappyRead($data . 'INSTALLED', false)[0] !== $matches[1][0]) { cloudFail(31); }
        $salt = cloudSnappyMeta($data . 'SALT.php', false); // Metadata only, never read the salt.
        if ($salt['size'] < 32 || $salt['size'] > 4096) { cloudFail(31); }
    };
    // Canonical configuration skips vendor Load/Save, not existing-state checks.
    if (!$initialize) { $initialized(); }
    cloudSnappyConfigure($file, $canonical, static function () use ($file, $matches, $initialized): array {
        \OCA\SnappyMail\Util\SnappyMailHelper::loadApp();
        if (APP_PRIVATE_DATA . 'configs/application.ini' !== $file || APP_CONFIGURATION_NAME !== ''
            || APP_VERSION !== $matches[1][0]) { cloudFail(31); }
        $config = \RainLoop\Api::Config();
        $initialized();
        return [$config, APP_VERSION];
    }, $initialize);
}

function cloudWriteFreshConfig(string $file, string $contents): void {
    $directory = dirname($file);
    if (is_link($directory)) {
        cloudFail(27);
    }
    $staged = tempnam($directory, '.nextcloud-');
    if ($staged === false) {
        cloudFail(27);
    }
    try {
        // tempnam can fall back to the system temp directory. Keep both names
        // on the app filesystem, and publish the complete file without replacing
        // any directory entry. PHP's fopen('x') can follow a dangling symlink.
        if (dirname($staged) !== realpath($directory)
            || file_put_contents($staged, $contents) !== strlen($contents)
            || is_link($file) || !link($staged, $file)) {
            cloudFail(27);
        }
    } finally {
        if (!unlink($staged)) {
            cloudFail(27);
        }
    }
}

function cloudInstall(array $c, array $secret): void {
    cloudWWW();
    cloudCode($c);
    $db = cloudPDO($c, $secret['db_password']);
    cloudRequirePristine($c, $db, CLOUD_APP . '/config', '/var/nc-data');
    umask(0077);
    $initial = array_replace(cloudSystemConfig($c), [
        'installed' => false,
        // Setup can log SQL and raw exception context. Only our fixed error
        // categories go to the private phase log; publish restores production logging.
        'logfile' => '/dev/null', 'loglevel' => 4,
    ]);
    $file = CLOUD_APP . '/config/config.php';
    $contents = "<?php\n\$CONFIG = " . var_export($initial, true) . ";\n";
    cloudWriteFreshConfig($file, $contents);
    cloudBoot($c, 'maintenance:install');
    $input = new Symfony\Component\Console\Input\ArrayInput([
        'command' => 'maintenance:install', '--no-interaction' => true,
        '--database' => cloudDatabaseType($c), '--database-name' => 'nextcloud',
        '--database-user' => 'nextcloud', '--database-host' => '127.0.0.1',
        '--database-pass' => $secret['db_password'], '--admin-user' => $c['admin_username'],
        // Setup::install HTML-decodes even CLI passwords.
        '--admin-pass' => htmlspecialchars($secret['admin_password'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'),
        '--admin-email' => $c['admin_email'], '--data-dir' => '/var/nc-data',
    ]);
    $input->setInteractive(false);
    // loadCommands requires ConsoleOutputInterface. Drop all upstream output,
    // including exception rendering on its separate error stream.
    $output = new class extends Symfony\Component\Console\Output\ConsoleOutput {
        protected function doWrite(string $message, bool $newline): void {}
    };
    $output->setErrorOutput(new Symfony\Component\Console\Output\NullOutput());
    $application = OCP\Server::get(OC\Console\Application::class);
    // Nextcloud binds only global options while loading commands. Modern
    // Symfony rejects command-specific ArrayInput options at that point; pass
    // credentials only to run(), after maintenance:install is registered.
    $registration = new Symfony\Component\Console\Input\ArrayInput([]);
    $registration->setInteractive(false);
    $application->loadCommands($registration, $output);
    $application->setAutoExit(false);
    if ($application->run($input, $output) !== 0) {
        cloudFail(24);
    }
    cloudInstalled($c);
}

function cloudMimetypeRepair(array $c): void {
    cloudInstalled($c);
    cloudBoot($c, 'mimetype-repair');
    if (OCP\Util::needUpgrade()) {
        cloudFail(22);
    }
    // Reviewed 2026-10-15: nextcloud/server v35.0.0 and v35.0.1,
    // lib/private/Repair/RepairMimeTypes.php and Migration/NullOutput.php.
    // run() alone owns the final files/mimetype_version write. Do not invoke
    // maintenance:repair's unrelated enabled-app hooks or fake that version.
    $repair = OCP\Server::get(OC\Repair\RepairMimeTypes::class);
    $repair->run(new OC\Migration\NullOutput());
    // Check only AFTER run: the native dry run retains a change counter.
    if ($repair->migrationsAvailable()) {
        cloudFail(30);
    }
}

function cloudConnectorId(array $c): string {
    $backend = $c['office_backend'];
    $ids = ['onlyoffice' => 'onlyoffice', 'eurooffice' => 'eurooffice', 'collabora' => 'richdocuments'];
    if (!isset($ids[$backend])) { cloudFail(10); }
    return $ids[$backend];
}

function cloudPublicFd(int $fd, int $maximum) {
    $stream = fopen('php://fd/' . $fd, 'rb');
    if ($stream === false) { cloudFail(29); }
    $stat = fstat($stream);
    if ($stat === false || $stat['uid'] !== 0 || ($stat['mode'] & 0170000) !== 0100000
        || !in_array($stat['mode'] & 0777, [0400, 0600], true) || $stat['size'] > $maximum) { cloudFail(29); }
    return $stream;
}

function cloudIntegrationSettings(array $c, array $input): array {
    $talk = $c['talk'] ?? null;
    $backend = $c['office_backend'];
    if ($backend === 'none' && $talk === null) { cloudFail(10); }
    cloudExact($input, $talk === null ? ['connector'] : ['connector', 'talk']);
    if (!is_array($input['connector'])) { cloudFail(10); }
    $jwt = in_array($backend, ['onlyoffice', 'eurooffice'], true);
    cloudExact($input['connector'], $jwt ? ['jwt_secret'] : []);
    $jwtSecret = $input['connector']['jwt_secret'] ?? null;
    if (($jwt && !cloudString($jwtSecret, 32))
        || ($backend === 'eurooffice' && !preg_match('/\A[a-fA-F0-9]{64}\z/', $jwtSecret))) { cloudFail(10); }
    $apps = [];
    if ($backend !== 'none') {
        $apps[cloudConnectorId($c)] = $backend === 'collabora' ? [
            'wopi_url' => 'http://' . $c['onlyoffice_ip'] . ':8081/collabora/',
            'wopi_callback_url' => cloudWopiCallbackUrl($c), 'wopi_allowlist' => $c['onlyoffice_ip'] . '/32',
        ] : [
            'DocumentServerUrl' => $c['public_url'] . $backend . '/',
            'DocumentServerInternalUrl' => 'http://' . $c['onlyoffice_ip'] . ':8081/',
            'StorageUrl' => $c['storage_url'], 'jwt_secret' => $jwtSecret,
            'jwt_header' => 'AuthorizationJWT', 'verify_peer_off' => 'false',
        ];
    }
    if ($talk !== null) {
        if (!is_array($input['talk'])) { cloudFail(10); }
        cloudExact($input['talk'], ['signaling_secret', 'turn_secret']);
        foreach ($input['talk'] as $secret) {
            if (!is_string($secret) || !preg_match('/\A[a-f0-9]{64}\z/', $secret)) { cloudFail(10); }
        }
        if (hash_equals($input['talk']['signaling_secret'], $input['talk']['turn_secret'])) { cloudFail(10); }
        // Talk25.0.7: signaling is JSON text, TURN is a typed sensitive ARRAY
        // (ConfigLexicon::TURN_SERVERS, Command/Turn/Add.php). Do not force a
        // JSON string into the typed array key, even though old Talk used one.
        $apps['spreed'] = [
            'signaling_servers' => json_encode(['servers' => [['server' => $talk['signaling_url'], 'verify' => true]],
                'secret' => $input['talk']['signaling_secret']], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
            'turn_servers' => [['schemes' => 'turn', 'server' => $talk['turn_server'],
                'secret' => $input['talk']['turn_secret'], 'protocols' => 'udp,tcp']],
        ];
    }
    return $apps;
}

function cloudIntegrationImport(array $c, array $input): void {
    $apps = cloudIntegrationSettings($c, $input); // ONE outer stdin read, all validation first.
    cloudInstalled($c);
    cloudBoot($c, 'config:import');
    if (OCP\Util::needUpgrade()) { cloudFail(22); }
    $manager = OCP\Server::get(OCP\App\IAppManager::class);
    $config = OCP\Server::get(OCP\IAppConfig::class);
    $legacy = OCP\Server::get(OCP\IConfig::class);
    foreach (array_keys($apps) as $id) {
        cloudObservedApp($manager, $legacy, $id);
    }
    cloudWriteIntegrationSettings($apps, $config, $legacy);
    cloudTalkObserved($c);
}

function cloudWriteIntegrationSettings(array $apps, object $config, object $legacy): void {
    // NC35's hasKey(..., null) sees both fast and lazy stored keys without
    // mistaking the Talk lexicon's empty TURN default for an incumbent row.
    // Check both keys before writing any integration, including office.
    foreach (array_keys($apps['spreed'] ?? []) as $key) {
        if ($config->hasKey('spreed', $key, null)) { cloudFail(35); }
    }
    foreach ($apps as $id => $settings) {
        foreach ($settings as $key => $value) {
            $sensitive = $id === 'spreed' ? $key === 'turn_servers' : $key === 'jwt_secret';
            if ($id === 'spreed' && $key === 'signaling_servers') {
                // Talk25's legacy reader cannot decrypt, and its OCC writer
                // needs MIXED so a later talk:signaling:add can change it.
                $legacy->setAppValue($id, $key, $value);
                $actual = $legacy->getAppValue($id, $key, '');
            } elseif ($id === 'spreed' && $key === 'turn_servers') {
                $config->setValueArray($id, $key, $value, false, true);
                $actual = $config->getValueArray($id, $key, []);
            } else {
                $config->setValueString($id, $key, $value, false, $sensitive);
                $actual = $config->getValueString($id, $key, '');
            }
            if ($actual !== $value || ($sensitive && !$config->isSensitive($id, $key))) { cloudFail(25); }
            if ($id === 'spreed' && (!$config->hasKey($id, $key, false)
                || $config->isSensitive($id, $key) !== $sensitive)) { cloudFail(25); }
        }
    }
}

function cloudTalkObserved(array $c): void {
    if (!isset($c['talk'])) { return; }
    // Use Talk's actual legacy consumer, not the typed getter that decrypts
    // even incorrectly stored settings. These getters do not create token keys
    // or contact the backend; compatibility/media proof is a separate check.
    $talk = OCP\Server::get(OCA\Talk\Config::class);
    $servers = $talk->getSignalingServers();
    if ($talk->getSignalingMode() !== 'external' || count($servers) !== 1
        || ($servers[0]['server'] ?? null) !== $c['talk']['signaling_url']
        || ($servers[0]['verify'] ?? null) !== true
        || $talk->getSignalingSecret() === '') { cloudFail(25); }
    // TURN is a typed-sensitive array, unlike Talk's legacy signaling value.
    // Observe only: never import secrets, refresh DNS or repair configuration.
    $config = OCP\Server::get(OCP\IAppConfig::class);
    if (!$config->hasKey('spreed', 'turn_servers', null)
        || !$config->isSensitive('spreed', 'turn_servers')
        || $config->isLazy('spreed', 'turn_servers')) { cloudFail(25); }
    $turn = $config->getValueArray('spreed', 'turn_servers', []);
    if ($talk->getTurnServers(false) !== $turn
        || array_keys($turn) !== [0] || !is_array($turn[0]) || count($turn[0]) !== 4
        || ($turn[0]['server'] ?? null) !== $c['talk']['turn_server']
        || ($turn[0]['schemes'] ?? null) !== 'turn'
        || ($turn[0]['protocols'] ?? null) !== 'udp,tcp'
        || !is_string($turn[0]['secret'] ?? null)
        || !preg_match('/\A[a-f0-9]{64}\z/', $turn[0]['secret'])) { cloudFail(25); }
}

function cloudPushObserved(array $c): void {
    cloudInstalled($c);
    cloudBoot($c, 'client-push-proof');
    if (OCP\Util::needUpgrade()) { cloudFail(22); }
    $manager = OCP\Server::get(OCP\App\IAppManager::class);
    $config = OCP\Server::get(OCP\IConfig::class);
    $selection = cloudPushSelection();
    $digest = hash_file('sha256', '/usr/local/libexec/fledglet/notify_push');
    if (cloudObservedApp($manager, $config, 'notify_push') !== $selection['app_version']
        || $config->getAppValue('notify_push', 'base_endpoint', '') !== $c['public_url'] . 'push'
        || $digest !== $selection['native']['sha256']) { cloudFail(25); }
}

function cloudObservedApp(object $manager, object $config, string $id): string {
    $info = $manager->getAppInfo($id);
    if (!$info || ($info['id'] ?? null) !== $id || !$manager->isEnabledForAnyone($id)
        || !cloudString($info['version'] ?? null, 1, 128)
        || $config->getAppValue($id, 'installed_version', '') !== $info['version']) { cloudFail(25); }
    return $info['version'];
}

function cloudPushSelection(): array {
    $stream = cloudPublicFd(4, 65536);
    $s = cloudRead($stream); fclose($stream);
    return cloudPushSelectionRecord($s);
}

function cloudPushSelectionRecord(array $s): array {
    cloudExact($s, ['app_version', 'native']);
    if (!is_string($s['app_version']) || !preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+\z/', $s['app_version'])
        || !is_array($s['native'])) { cloudFail(29); }
    $n = $s['native'];
    cloudExact($n, ['version', 'url', 'sha256', 'size', 'architecture']);
    if (!is_string($n['version']) || !preg_match('/\A[0-9]+\.[0-9]+\.[0-9]+\z/', $n['version'])
        || substr($n['version'], 0, strrpos($n['version'], '.')) !== substr($s['app_version'], 0, strrpos($s['app_version'], '.'))
        || $n['url'] !== 'https://github.com/nextcloud/notify_push/releases/download/v' . $n['version'] . '/notify_push-x86_64-unknown-freebsd'
        || !is_string($n['sha256']) || !preg_match('/\A[a-f0-9]{64}\z/', $n['sha256'])
        || !is_int($n['size']) || $n['size'] < 64 || $n['size'] > 67108864 || $n['architecture'] !== 'amd64') { cloudFail(29); }
    return $s;
}

function cloudWsRead($stream, int $length, float $deadline): string {
    if ($length < 0 || $length > 8192) { cloudFail(25); }
    $data = '';
    while (strlen($data) < $length) {
        if (microtime(true) >= $deadline) { cloudFail(25); }
        stream_set_timeout($stream, 1);
        $part = fread($stream, $length - strlen($data));
        if ($part === false || ($part === '' && feof($stream))) { cloudFail(25); }
        $data .= $part;
    }
    return $data;
}

function cloudWsWrite($stream, string $bytes): void {
    $deadline = microtime(true) + 5;
    while ($bytes !== '') {
        if (microtime(true) >= $deadline) { cloudFail(25); }
        stream_set_timeout($stream, 1);
        $written = fwrite($stream, $bytes);
        if ($written === false || $written === 0) { cloudFail(25); }
        $bytes = substr($bytes, $written);
    }
}

function cloudWsSend($stream, string $message, int $opcode = 1): void {
    if (strlen($message) > 125 || !in_array($opcode, [1, 8, 10], true)) { cloudFail(25); }
    $mask = random_bytes(4);
    $data = $message;
    for ($i = 0; $i < strlen($data); $i++) { $data[$i] = $data[$i] ^ $mask[$i % 4]; }
    cloudWsWrite($stream, chr(0x80 | $opcode) . chr(0x80 | strlen($message)) . $mask . $data);
}

function cloudWsMessage($stream, float $deadline): string {
    for ($frames = 0; $frames < 8; $frames++) {
        $head = cloudWsRead($stream, 2, $deadline);
        $first = ord($head[0]); $second = ord($head[1]);
        if (($first & 0xf0) !== 0x80 || ($second & 0x80) !== 0) { cloudFail(25); }
        $length = $second & 0x7f;
        if ($length === 126) { $length = unpack('n', cloudWsRead($stream, 2, $deadline))[1]; }
        elseif ($length === 127) { cloudFail(25); }
        $body = cloudWsRead($stream, $length, $deadline);
        if (($first & 15) === 9 && $length <= 125) { cloudWsSend($stream, $body, 10); continue; }
        if (($first & 15) !== 1) { cloudFail(25); }
        return $body;
    }
    cloudFail(25);
}

function cloudWsHandshake(string $headers, string $key): void {
    if (!str_ends_with($headers, "\r\n\r\n")
        || !preg_match('~\AHTTP/1\.1 101(?: [^\r\n]*)?\r\n~', $headers)
        || !preg_match('/\r\nUpgrade:[ \t]*websocket[ \t]*\r\n/i', $headers)
        || !preg_match('/\r\nConnection:(?:[^,\r\n]*,)*[ \t]*Upgrade[ \t]*(?:,|\r\n)/i', $headers)
        || !preg_match('/\r\nSec-WebSocket-Accept:[ \t]*([^\r\n]+)\r\n/i', $headers, $accept)
        || !hash_equals(base64_encode(sha1($key . '258EAFA5-E914-47DA-95CA-C5AB0DC85B11', true)), trim($accept[1]))) { cloudFail(25); }
}

function cloudPushProof(array $c): void {
    // INSTALL ONLY: creates short-lived native pre-auth/Redis events, never an
    // account/password or persistent session credential. Verify must not call it.
    cloudPushObserved($c);
    OCP\Server::get(OC\AppFramework\Bootstrap\Coordinator::class)->runLazyRegistration('notify_push');
    $queue = OCP\Server::get(OCA\NotifyPush\Queue\IQueue::class);
    if (!$queue instanceof OCA\NotifyPush\Queue\RedisQueue
        || OCP\Server::get(OCP\IUserManager::class)->get($c['admin_username']) === null) { cloudFail(25); }
    $host = $c['public_hostname'];
    $port = parse_url($c['public_url'], PHP_URL_PORT) ?? 443;
    $context = stream_context_create(['ssl' => ['verify_peer' => true, 'verify_peer_name' => true,
        'allow_self_signed' => false, 'peer_name' => $host, 'SNI_enabled' => true,
        'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT]]);
    $stream = stream_socket_client('tls://' . $host . ':' . $port, $errorCode, $errorText, 5, STREAM_CLIENT_CONNECT, $context);
    if ($stream === false) { cloudFail(25); }
    try {
        $key = base64_encode(random_bytes(16));
        cloudWsWrite($stream, "GET /push/ws HTTP/1.1\r\nHost: " . cloudAuthority($c)
            . "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " . $key . "\r\n\r\n");
        $headers = ''; $deadline = microtime(true) + 10;
        while (!str_ends_with($headers, "\r\n\r\n") && strlen($headers) < 8192) { $headers .= cloudWsRead($stream, 1, $deadline); }
        cloudWsHandshake($headers, $key);
        $token = bin2hex(random_bytes(32));
        $queue->push('notify_pre_auth', ['user' => $c['admin_username'], 'token' => $token]);
        usleep(100000);
        cloudWsSend($stream, ''); cloudWsSend($stream, $token);
        if (cloudWsMessage($stream, microtime(true) + 10) !== 'authenticated') { cloudFail(25); }
        usleep(100000); // server registers event receiver immediately after auth response
        $message = 'fledglet_probe_' . bin2hex(random_bytes(16));
        $queue->push('notify_custom', ['user' => $c['admin_username'], 'message' => $message]);
        if (cloudWsMessage($stream, microtime(true) + 10) !== $message) { cloudFail(25); }
        cloudWsSend($stream, '', 8);
    } finally { fclose($stream); }
}

function cloudHaRP(array $c, array $input, bool $register): void {
    cloudExact($input, ['ip', 'net', 'frp', 'harp_shared_key']);
    if (($c['enable_harp'] ?? false) !== true
        || !is_string($input['ip']) || !filter_var($input['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)
        || !cloudString($input['net'], 1, 63) || !preg_match('/\A[a-z][a-z0-9-]*\z/', $input['net'])
        || !cloudString($input['frp'], 6, 68) || !preg_match('/\A[a-z][a-z0-9-]*:8782\z/', $input['frp'])
        || !cloudString($input['harp_shared_key'], 64, 64)
        || !preg_match('/\A[a-f0-9]{64}\z/', $input['harp_shared_key'])) {
        cloudFail(10);
    }
    cloudInstalled($c);
    cloudBoot($c, $register ? 'harp-register' : 'harp-verify');
    if (OCP\Util::needUpgrade()) {
        cloudFail(22);
    }
    $manager = OCP\Server::get(OCP\App\IAppManager::class);
    cloudObservedApp($manager, OCP\Server::get(OCP\IConfig::class), 'app_api');
    $manager->loadApp('app_api');
    cloudHarpDaemon($c['public_url'], $input, $register);
}

function cloudHarpDaemon(string $publicUrl, array $input, bool $register): void {
    $name = 'cloud-harp';
    $displayName = 'Nextcloud HaRP';
    $host = $input['ip'] . ':8780';
    $mapper = OCP\Server::get(OCA\AppAPI\Db\DaemonConfigMapper::class);
    $config = OCP\Server::get(OCP\IAppConfig::class);
    $defaultKey = 'default_daemon_config';
    $created = null;
    if ($register) {
        // The mapper distinguishes absence from read failure. Inspect just
        // this name and the default slot; unrelated non-defaults may coexist.
        try {
            $mapper->findByName($name);
            cloudFail(32);
        } catch (OCP\AppFramework\Db\DoesNotExistException) {
            // The intended name is unused.
        }
        if ($config->hasKey('app_api', $defaultKey, null)) {
            cloudFail(32);
        }
        // Use the same AppAPI insert and encryption as OCC and its own UI.
        // OCC can exit zero after skipping a duplicate; this service returns
        // the inserted row, or null on failure (including a name collision).
        $service = OCP\Server::get(OCA\AppAPI\Service\DaemonConfigService::class);
        $created = $service->registerDaemonConfig([
            'name' => $name, 'display_name' => $displayName,
            'accepts_deploy_id' => 'docker-install', 'protocol' => 'http', 'host' => $host,
            'deploy_config' => [
                'net' => $input['net'], 'nextcloud_url' => $publicUrl,
                'haproxy_password' => $input['harp_shared_key'],
                'computeDevice' => ['id' => 'cpu', 'label' => 'CPU'],
                'harp' => ['frp_address' => $input['frp'], 'docker_socket_port' => '24000', 'exapp_direct' => false],
                'kubernetes' => null,
            ],
        ]);
        if ($created === null || $created->getId() === null) {
            cloudFail(32);
        }
    }
    try {
        $daemon = $mapper->findByName($name);
    } catch (OCP\AppFramework\Db\DoesNotExistException) {
        cloudFail(32);
    }
    if ($created !== null && $daemon->getId() !== $created->getId()) {
        cloudFail(32);
    }
    $settings = $daemon->getDeployConfig();
    $crypto = OCP\Server::get(OCP\Security\ICrypto::class);
    if ($daemon->getName() !== $name || $daemon->getDisplayName() !== $displayName
        || $daemon->getHost() !== $host || $daemon->getProtocol() !== 'http'
        || $daemon->getAcceptsDeployId() !== 'docker-install'
        || ($settings['net'] ?? null) !== $input['net']
        || ($settings['nextcloud_url'] ?? null) !== rtrim($publicUrl, '/')
        || ($settings['computeDevice']['id'] ?? null) !== 'cpu'
        || ($settings['harp']['frp_address'] ?? null) !== $input['frp']
        || ($settings['harp']['docker_socket_port'] ?? null) !== '24000'
        || ($settings['harp']['exapp_direct'] ?? null) !== false
        || !is_string($settings['haproxy_password'] ?? null)
        || !hash_equals($input['harp_shared_key'], $crypto->decrypt($settings['haproxy_password']))) {
        cloudFail(32);
    }
    if (($register && !$config->setValueString('app_api', $defaultKey, $name, lazy: true))
        || !$config->hasKey('app_api', $defaultKey, true)
        || $config->getValueString('app_api', $defaultKey, '', lazy: true) !== $name) {
        cloudFail(32);
    }
    // AppAPI's own Check Connection uses the same read-only Docker ping.
    $docker = OCP\Server::get(OCA\AppAPI\DeployActions\DockerActions::class);
    $docker->initGuzzleClient($daemon);
    if (!$docker->ping($docker->buildDockerUrl($daemon))) {
        cloudFail(33);
    }
}

function cloudCheckHarpFrontend(array $c): void {
    if (($c['enable_harp'] ?? false) !== true) { cloudFail(10); }
    // The exact bare prefix is rejected by the frontend itself. Verify its
    // marker without touching HaRP, sending credentials or following redirects.
    $probe = curl_init(rtrim($c['public_url'], '/') . '/exapps');
    $body = '';
    if ($probe === false || !curl_setopt_array($probe, [
        CURLOPT_PROXY => '',
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CONNECTTIMEOUT => 4,
        CURLOPT_TIMEOUT => 8,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$body): int {
            if (strlen($body) + strlen($chunk) > 4096) { return 0; }
            $body .= $chunk;
            return strlen($chunk);
        },
    ]) || curl_exec($probe) !== true || curl_getinfo($probe, CURLINFO_RESPONSE_CODE) !== 403
        || !str_contains($body, 'Nextcloud HaRP public route boundary')) {
        cloudFail(33);
    }
}

function cloudMain(array $args): int {
    $buffer = ob_get_level();
    try {
        if (PHP_SAPI !== 'cli') {
            cloudFail(11);
        }
        $mode = $args[1] ?? '';
        $secretPhase = in_array($mode, ['database', 'install', 'integration-import', 'push-proof', 'harp-register', 'harp-verify'], true);
        if ($secretPhase || in_array($mode, ['installed-check', 'mimetype-repair', 'snappymail-configure', 'external-storage-check'], true)) {
            ini_set('log_errors', '0');
            ini_set('error_log', '/dev/null');
            ini_set('display_errors', '0');
            ini_set('zend.exception_ignore_args', '1');
            ob_start(static fn (string $text): string => '', 8192);
        }
        // mdo(1) on FreeBSD 15.1 retains inherited descriptors (usr.bin/mdo/mdo.c).
        $public = fopen(posix_geteuid() === 0 ? CLOUD_SETTINGS : 'php://fd/3', 'rb');
        if ($public === false) {
            cloudFail(10);
        }
        $c = cloudValidate(cloudRead($public));
        fclose($public);
        switch ($mode) {
            case 'worker-settings':
                echo implode(' ', [$c['repository'], $c['database'], $c['nextcloud_release'],
                    $c['php_package'], $c['office_backend']]), "\n";
                break;
            case 'server-edition': echo $c['nextcloud_edition'] ?? 'community', "\n"; break;
            case 'db-buffer': echo $c['db_buffer_mb'], "\n"; break;
            case 'db-connections': echo max(32, $c['php_children'] + 16), "\n"; break;
            case 'web-server': echo ($c['web_server'] ?? 'apache'), "\n"; break;
            case 'harp-selected': echo ($c['enable_harp'] ?? false) ? "yes\n" : "no\n"; break;
            case 'harp-frontend-check': cloudCheckHarpFrontend($c); break;
            case 'native-talk': echo isset($c['talk']) ? "yes\n" : "no\n"; break;
            case 'external-storage-check': cloudExternalCheck($c); break;
            case 'push-endpoint': echo $c['public_url'], "push\n"; break;
            case 'push-digest': echo cloudPushSelection()['native']['sha256'], "\n"; break;
            case 'push-listener':
                $socket = stream_socket_client('tcp://127.0.0.1:7867', $errno, $error, 1);
                if ($socket === false) { cloudFail(25); }
                fclose($socket); break; // Observational bind probe, NOT application readiness.
            case 'wopi-callback':
                if (($c['office_backend']) !== 'collabora') { cloudFail(10); }
                echo cloudWopiCallbackUrl($c), "\n";
                break;
            case 'get':
                if (!in_array($args[2] ?? '', ['tls_mode', 'public_hostname', 'public_url', 'onlyoffice_ip', 'acme_email'], true)
                    || !array_key_exists($args[2], $c)) {
                    cloudFail(10);
                }
                echo $c[$args[2]], "\n";
                break;
            case 'apps':
                $apps = [...$c['nextcloud_apps'], 'notify_push'];
                if ($c['office_backend'] !== 'none') { $apps[] = cloudConnectorId($c); }
                if ($c['enable_harp'] ?? false) { $apps[] = 'app_api'; }
                sort($apps, SORT_STRING);
                echo implode("\n", $apps); break;
            case 'app-state':
                $id = $args[2] ?? '';
                $apps = json_decode(file_get_contents($args[3]), true, 32, JSON_THROW_ON_ERROR);
                $installed = file_get_contents($args[4]);
                $bundled = false;
                if (trim($installed) === '' && isset($apps['disabled'][$id])) {
                    $manifest = json_decode(file_get_contents(CLOUD_APP . '/core/shipped.json'), true, 16, JSON_THROW_ON_ERROR);
                    $bundled = in_array($id, $manifest['shippedApps'], true);
                }
                echo cloudOptionalAppState($id, $apps, $installed, $bundled), "\n";
                break;
            case 'render': echo cloudRender(file_get_contents($args[2]), $c); break;
            case 'patch-ini': echo cloudPatchIni(file_get_contents($args[3]), cloudRender(file_get_contents($args[2]), $c)); break;
            case 'system-config': echo json_encode(['system' => cloudSystemConfig($c)], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), "\n"; break;
            case 'code-check': cloudCode($c); break;
            case 'installed-check': cloudInstalled($c); break;
            case 'mimetype-repair': cloudMimetypeRepair($c); break;
            case 'database': cloudDatabase($c, cloudSecrets(cloudRead(STDIN), 'database')); break;
            case 'install': cloudInstall($c, cloudSecrets(cloudRead(STDIN), 'install')); break;
            case 'harp-register':
            case 'harp-verify':
                cloudHaRP($c, cloudRead(STDIN), $mode === 'harp-register'); break;
            case 'integration-import': cloudIntegrationImport($c, cloudRead(STDIN)); break;
            case 'push-proof': cloudPushProof($c); break;
            case 'snappymail-configure': cloudSnappyPath($c); break;
            default: cloudFail(10);
        }
        return 0;
    } catch (Throwable $error) {
        fwrite(STDERR, cloudDiagnostic($error) . "\n");
        return 1;
    } finally {
        while (ob_get_level() > $buffer) {
            ob_end_clean();
        }
    }
}

if (!defined('CLOUD_NEXTCLOUD_LIBRARY')) {
    exit(cloudMain($argv));
}
