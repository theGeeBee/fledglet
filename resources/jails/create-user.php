<?php
declare(strict_types=1);

/* Install-time CLI worker, root:www 0640 outside the web root.
 * The password arrives only on stdin and is exposed to occ in-process.
 */

function cloudUserValidate(array $value): array {
    if (array_diff(array_keys($value), ['username', 'password', 'display_name', 'email'])) {
        throw new RuntimeException('Unexpected account fields.');
    }
    foreach (['username', 'password', 'display_name', 'email'] as $key) {
        if (!isset($value[$key]) || !is_string($value[$key])
            || preg_match('/[\x00-\x1f\x7f]/', $value[$key])) {
            throw new RuntimeException('Invalid account field.');
        }
    }
    if (!preg_match('/\A[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}\z/', $value['username'])) {
        throw new RuntimeException('Invalid username.');
    }
    $length = preg_match_all('/./us', $value['password']);
    $value['display_name'] = trim($value['display_name'], ' ');
    $displayLength = preg_match_all('/./us', $value['display_name']);
    if ($length === false || $length < 14 || $length > 1024
        || $displayLength === false || $displayLength > 64 || $value['display_name'] === '0'
        || strlen($value['email']) > 254) {
        throw new RuntimeException('Invalid account detail length.');
    }
    return $value;
}

function cloudUserBootstrap(): void {
    $app = '/usr/local/www/nextcloud';
    $www = posix_getpwnam('www');
    if (PHP_SAPI !== 'cli' || $www === false || posix_geteuid() !== $www['uid']
        || fileowner($app . '/config/config.php') !== $www['uid'] || !chdir($app)) {
        throw new RuntimeException('Run the installed helper as www.');
    }
    umask(0077);
    ini_set('display_errors', '0');
    ini_set('log_errors', '0');
    ini_set('zend.exception_ignore_args', '1');
    // Keep ConsoleEvent/profiling metadata free of the stdin account payload.
    $GLOBALS['argv'] = $_SERVER['argv'] = [$app . '/occ'];
    $_SERVER['argc'] = 1;
    $_SERVER['SCRIPT_FILENAME'] = $_SERVER['SCRIPT_NAME'] = $_SERVER['PHP_SELF'] = $app . '/occ';
    define('OC_CONSOLE', 1);
    require $app . '/lib/versioncheck.php';
    require $app . '/lib/base.php';
    set_time_limit(0);
    if (!OCP\Server::get(OCP\IConfig::class)->getSystemValueBool('installed', false)) {
        throw new RuntimeException('Nextcloud is not installed.');
    }
}

function cloudUserCreate(array $value): array {
    if (OCP\Server::get(OCP\IConfig::class)->getSystemValueBool('maintenance', false)) {
        throw new RuntimeException('Cannot add a user during maintenance.');
    }
    if ($value['email'] !== '' && !OCP\Server::get(OCP\Mail\IEmailValidator::class)->isValid($value['email'])) {
        throw new RuntimeException('Invalid email.');
    }
    $options = ['command' => 'user:add', 'uid' => $value['username'],
        '--password-from-env' => true, '--no-interaction' => true, '--quiet' => true];
    foreach (['display_name' => '--display-name', 'email' => '--email'] as $key => $option) {
        if ($value[$key] !== '') {
            $options[$option] = $value[$key];
        }
    }
    $input = new Symfony\Component\Console\Input\ArrayInput($options);
    $input->setInteractive(false);
    // loadCommands requires ConsoleOutputInterface. Drop all upstream output,
    // including exception rendering on its separate error stream.
    $output = new class extends Symfony\Component\Console\Output\ConsoleOutput {
        protected function doWrite(string $message, bool $newline): void {}
    };
    $output->setErrorOutput(new Symfony\Component\Console\Output\NullOutput());
    $application = OCP\Server::get(OC\Console\Application::class);
    // NC35 binds only global options during registration. Command-specific
    // ArrayInput options belong to run(), once user:add has been registered.
    $registration = new Symfony\Component\Console\Input\ArrayInput([]);
    $registration->setInteractive(false);
    $application->loadCommands($registration, $output);
    $application->setAutoExit(false);
    putenv('NC_PASS');
    putenv('OC_PASS=' . $value['password']);
    unset($value['password']);
    try {
        $code = $application->run($input, $output);
    } finally {
        putenv('OC_PASS');
        unset($_ENV['OC_PASS'], $_SERVER['OC_PASS'], $_ENV['NC_PASS'], $_SERVER['NC_PASS']);
    }
    if ($code !== 0 || !OCP\Server::get(OCP\IUserManager::class)->userExists($value['username'])
        || OCP\Server::get(OCP\IGroupManager::class)->isAdmin($value['username'])) {
        throw new RuntimeException('Could not verify normal user creation.');
    }
    return ['created' => $value['username'], 'admin' => false];
}

function cloudUserMain(array $args): int {
    ob_start();
    try {
        if (PHP_SAPI !== 'cli' || count($args) !== 1) {
            throw new RuntimeException('Invalid user helper invocation.');
        }
        $raw = stream_get_contents(STDIN, 16385);
        if ($raw === false || strlen($raw) > 16384) {
            throw new RuntimeException('Input exceeds limit.');
        }
        $value = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
        unset($raw);
        if (!is_array($value) || array_is_list($value)) {
            throw new RuntimeException('Expected JSON account object.');
        }
        $value = cloudUserValidate($value);
        cloudUserBootstrap();
        $result = cloudUserCreate($value);
        ob_end_clean();
        echo json_encode($result, JSON_THROW_ON_ERROR), "\n";
        return 0;
    } catch (Throwable $error) {
        ob_end_clean();
        fwrite(STDERR, "Nextcloud user creation failed validation or execution.\n");
        return 1;
    }
}

if (!defined('CLOUD_USER_LIBRARY')) {
    exit(cloudUserMain($argv));
}
