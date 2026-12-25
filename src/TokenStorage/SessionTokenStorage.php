<?php

declare(strict_types=1);

namespace G\Csrf\TokenStorage;

/**
 * Stores the tokens in the PHP session.
 *
 * The session is started on demand, with the settings of the SessionConfig:
 *
 *   new SessionTokenStorage(new SessionConfig(
 *       name: '__Host-app',
 *       cookieSecure: true,
 *       cookieHttponly: true,
 *       cookieSamesite: 'Strict',
 *   ));
 *
 * @phpstan-type CsrfToken array{value: string, expires_at: int}
 * @phpstan-type CsrfTokensMap array<string, CsrfToken|list<CsrfToken>>
 */
class SessionTokenStorage implements TokenStorageInterface
{
    /** Names kept in a session, so that keys made from user data cannot fill it */
    private const int MAX_NAMES = 100;
    /** Default lifetime of an idle session (session.gc_maxlifetime): a longer one would be a lie */
    private const int DEFAULT_TTL = 1440;
    private const string FILES_MODULE = 'files';

    /**
     * @param SessionConfig $config Storage keys and session settings
     * @param int $defaultMaxTokens Default maximum number of tokens to store for stack keys (e.g. "form[5]")
     * when the max is not specified in the key.
     * @param int $ttl Time-to-live for tokens in seconds.
     *
     * @throws \InvalidArgumentException When the maximum or the TTL is below 1.
     */
    public function __construct(
        private readonly SessionConfig $config = new SessionConfig(),
        private readonly int $defaultMaxTokens = 10,
        private readonly int $ttl = self::DEFAULT_TTL,
    ) {
        if ($defaultMaxTokens < 1 || $ttl < 1) {
            throw new \InvalidArgumentException('The maximum number of tokens and the TTL must be at least 1.');
        }
    }

    public function setToken(#[\SensitiveParameter] string $token, ?string $key = null): void
    {
        $tokens = $this->getTokens();
        [$name, $maxTokens] = $this->parseKey($key);
        $item = ['value' => $token, 'expires_at' => time() + $this->ttl];

        $stored = $tokens[$name] ?? null;

        if ($stored !== null && isset($stored['value']) !== ($maxTokens === null)) {
            throw new \LogicException(
                "Key '{$name}' is already in use: a name is either a single token or a stack, never both."
            );
        }

        // Removed first: the names stay sorted from the least to the most recently used
        unset($tokens[$name]);

        if ($maxTokens === null) {
            $tokens[$name] = $item;
        } else {
            /** @var list<CsrfToken> $stack */
            $stack = $stored ?? [];
            $tokens[$name] = array_slice([$item, ...$stack], 0, $maxTokens);
        }

        $this->setTokens(array_slice($tokens, -self::MAX_NAMES, null, true));
    }

    public function getToken(?string $key = null): ?string
    {
        return $this->findCandidates($this->getTokens(), $key)[0]['value'] ?? null;
    }

    public function hasToken(#[\SensitiveParameter] string $token, ?string $key = null): bool
    {
        if ($token === '') {
            return false;
        }

        foreach ($this->findCandidates($this->getTokens(), $key) as $item) {
            if (hash_equals($item['value'], $token)) {
                return true;
            }
        }

        return false;
    }

    public function deleteToken(#[\SensitiveParameter] string $token, ?string $key = null): void
    {
        $this->consumeToken($token, $key);
    }

    public function clear(): void
    {
        $this->setTokens([]);
    }

    public function consumeToken(#[\SensitiveParameter] string $token, ?string $key = null): bool
    {
        // No token at all: a robot must not get a session file for each of its requests
        if ($token === '') {
            return false;
        }

        $tokens = $this->getTokens();
        [$name, $maxTokens] = $this->parseKey($key);

        foreach ($this->findCandidates($tokens, $key) as $i => $item) {
            // The value is always verified before deleting (no unconditional deletion)
            if (!hash_equals($item['value'], $token)) {
                continue;
            }

            if ($maxTokens === null) {
                unset($tokens[$name]);
            } else {
                /** @var list<CsrfToken> $stack */
                $stack = $tokens[$name];
                unset($stack[$i]);
                $tokens[$name] = array_values($stack);
            }

            $this->setTokens($tokens);

            return true;
        }

        return false;
    }

    /**
     * Splits a key into its name and, for a stack key ("name[]" or "name[5]"), its maximum size.
     *
     * @return array{string, int|null} Name and stack size (null for a scalar key)
     *
     * @throws \InvalidArgumentException On a stack of zero token.
     */
    private function parseKey(?string $key): array
    {
        $key ??= $this->config->defaultKey;

        if (preg_match('/^(.+?)\[(\d*)\]$/D', $key, $matches)) {
            $maxTokens = $matches[2] === '' ? $this->defaultMaxTokens : (int) $matches[2];
            if ($maxTokens < 1) {
                throw new \InvalidArgumentException("A stack must hold at least one token: '{$key}'.");
            }

            return [$matches[1], $maxTokens];
        }

        return [$key, null];
    }

    /**
     * Returns the tokens a key gives access to, most recent first: the whole stack for a stack key,
     * the single token for a scalar key, nothing when the stored type does not match the key type.
     *
     * @param CsrfTokensMap $tokens
     *
     * @return list<CsrfToken>
     */
    private function findCandidates(array $tokens, ?string $key): array
    {
        [$name, $maxTokens] = $this->parseKey($key);
        $stored = $tokens[$name] ?? null;

        if ($stored === null || isset($stored['value']) !== ($maxTokens === null)) {
            return [];
        }

        /** @var list<CsrfToken> */
        return $maxTokens === null ? [$stored] : $stored;
    }

    /**
     * Starts the session when needed: in a long-running worker the storage outlives the request
     * it was created in, so the session cannot be started once and for all by the constructor.
     *
     * @throws \RuntimeException When the session cannot be started, tokens being then lost.
     */
    private function ensureSession(): void
    {
        if (session_status() === PHP_SESSION_NONE) {
            $this->applySessionConfig($this->config);
            // Strict mode: an identifier chosen by someone else is never adopted (session fixation)
            if (!@session_start(['use_strict_mode' => true, 'use_only_cookies' => true])) {
                // The path of the session may hold a password (redis)
                $reason = preg_replace('/ ?\(path: .*\)/s', '', error_get_last()['message'] ?? '') ?? '';
                throw new \RuntimeException("The session cannot be started. $reason");
            }
        }
    }

    private function applySessionConfig(SessionConfig $config): void
    {
        if ($config->name !== null) {
            session_name($config->name);
        }

        if ($config->moduleName !== null) {
            session_module_name($config->moduleName);
        }

        if ($config->savePath !== null) {
            // "files" also accepts "depth;/path" and "depth;mode;/path"
            $directory = substr($config->savePath, (int) strrpos(';' . $config->savePath, ';'));
            if (session_module_name() === self::FILES_MODULE && (!is_dir($directory) || !is_writable($directory))) {
                // The path of another module may hold a password: never put it in a message
                throw new \InvalidArgumentException(sprintf("Invalid session save path: '%s'.", $directory));
            }
            session_save_path($config->savePath);
        }

        if ($config->cacheLimiter !== null) {
            session_cache_limiter($config->cacheLimiter);
        }

        if ($config->cacheExpire !== null) {
            session_cache_expire($config->cacheExpire);
        }

        $cookieOptions = [
            'httponly' => $config->cookieHttponly ?? true,
            'samesite' => $config->cookieSamesite
                ?? match (strtolower((string) ini_get('session.cookie_samesite'))) {
                    'strict' => 'Strict',
                    'none' => 'None',
                    default => 'Lax',
                },
        ];
        if ($config->cookieLifetime !== null) {
            $cookieOptions['lifetime'] = $config->cookieLifetime;
        }
        if ($config->cookiePath !== null) {
            $cookieOptions['path'] = $config->cookiePath;
        }
        if ($config->cookieDomain !== null) {
            $cookieOptions['domain'] = $config->cookieDomain;
        }
        if ($config->cookieSecure !== null) {
            $cookieOptions['secure'] = $config->cookieSecure;
        }

        session_set_cookie_params($cookieOptions);
    }

    /**
     * Returns the stored tokens that have not expired yet.
     *
     * @return CsrfTokensMap
     */
    private function getTokens(): array
    {
        $this->ensureSession();

        $now = time();
        $tokens = [];
        $stored = $_SESSION[$this->config->sessionKey] ?? [];

        foreach (is_array($stored) ? $stored : [] as $name => $data) {
            if (!is_array($data)) {
                continue;
            }

            if (isset($data['expires_at'])) {
                if ($data['expires_at'] >= $now) {
                    $tokens[(string) $name] = $data;
                }
                continue;
            }

            $stack = array_values(array_filter(
                $data,
                static fn(mixed $item): bool => is_array($item) && ($item['expires_at'] ?? 0) >= $now
            ));

            if ($stack !== []) {
                $tokens[(string) $name] = $stack;
            }
        }

        /** @var CsrfTokensMap */
        return $tokens;
    }

    /**
     * @param CsrfTokensMap $tokens
     */
    private function setTokens(array $tokens): void
    {
        $this->ensureSession();

        $_SESSION[$this->config->sessionKey] = $tokens;
    }
}
