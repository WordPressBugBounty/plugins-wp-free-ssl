<?php
/**
 * Lockout-proof Force HTTPS redirection and runtime mixed-content fixer.
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class HttpsManager {

	/**
	 * Register runtime hooks.
	 *
	 * @return void
	 */
	public function registerHooks(): void {
		if ( $this->isKillSwitchActive() ) {
			return;
		}

		$settings = OptionsManager::getAll();

		if ( ! empty( $settings['normalize_proxy_https'] ) ) {
			$this->normalizeProxyHttps();
		}

		if ( OptionsManager::isPro() && ! empty( $settings['secure_auth_cookies'] ) && $this->isRequestSsl() ) {
			add_filter( 'secure_auth_cookie', '__return_true' );
			add_filter( 'secure_logged_in_cookie', '__return_true' );
		}

		if ( empty( $settings['force_https'] ) && empty( $settings['mixed_content_fixer'] ) ) {
			return;
		}

		if ( ! empty( $settings['force_https'] ) && ( $settings['redirect_method'] ?? 'php' ) === 'php' ) {
			add_action( 'template_redirect', array( $this, 'maybeRedirectToHttps' ), 1 );
		}

		if ( ! empty( $settings['mixed_content_fixer'] ) ) {
			if ( is_admin() ) {
				if ( ! empty( $settings['mixed_content_admin'] ) ) {
					add_action( 'admin_init', array( $this, 'startBuffer' ), 2 );
				}
			} else {
				add_action( 'template_redirect', array( $this, 'startBuffer' ), 2 );
			}
		}
	}

	/**
	 * Normalize $_SERVER['HTTPS'] early for Cloudflare Flexible SSL / reverse proxies
	 * so WordPress core's is_ssl() returns true everywhere including wp-admin.
	 *
	 * @param array<string, mixed>|null $server Optional $_SERVER override (passed by reference).
	 * @return bool True when HTTPS flag was normalized.
	 */
	public function normalizeProxyHttps( ?array &$server = null ): bool {
		if ( $this->isKillSwitchActive() ) {
			return false;
		}

		if ( $server === null ) {
			$srv = &$_SERVER;
		} else {
			$srv = &$server;
		}

		if ( isset( $srv['HTTPS'] ) && ( strtolower( (string) $srv['HTTPS'] ) === 'on' || (string) $srv['HTTPS'] === '1' ) ) {
			return false;
		}

		$isProxiedSsl = false;

		if ( isset( $srv['HTTP_X_FORWARDED_PROTO'] ) ) {
			$protos = array_map( 'trim', explode( ',', strtolower( (string) $srv['HTTP_X_FORWARDED_PROTO'] ) ) );
			if ( in_array( 'https', $protos, true ) ) {
				$isProxiedSsl = true;
			}
		}

		if ( ! $isProxiedSsl && isset( $srv['HTTP_X_FORWARDED_SSL'] ) && strtolower( (string) $srv['HTTP_X_FORWARDED_SSL'] ) === 'on' ) {
			$isProxiedSsl = true;
		}

		if ( ! $isProxiedSsl && isset( $srv['HTTP_CF_VISITOR'] ) ) {
			$visitor = json_decode( (string) $srv['HTTP_CF_VISITOR'], true );
			if ( is_array( $visitor ) && isset( $visitor['scheme'] ) && strtolower( (string) $visitor['scheme'] ) === 'https' ) {
				$isProxiedSsl = true;
			}
		}

		if ( $isProxiedSsl ) {
			$srv['HTTPS'] = 'on';
			if ( ! isset( $srv['SERVER_PORT'] ) || (string) $srv['SERVER_PORT'] === '' ) {
				$srv['SERVER_PORT'] = 443;
			}
			return true;
		}

		return false;
	}

	/**
	 * Emergency wp-config.php kill-switch.
	 *
	 * Define WPSSL_DISABLE_HTTPS or SSLKIT_DISABLE_HTTPS as true to immediately bypass redirects.
	 *
	 * @return bool
	 */
	public function isKillSwitchActive(): bool {
		if ( defined( 'SSLKIT_DISABLE_HTTPS' ) && SSLKIT_DISABLE_HTTPS ) {
			return true;
		}
		if ( defined( 'WPSSL_DISABLE_HTTPS' ) && WPSSL_DISABLE_HTTPS ) {
			return true;
		}
		return false;
	}

	/**
	 * Detect HTTPS including Cloudflare and reverse-proxy forwarded headers.
	 *
	 * @param array<string, mixed>|null $server Optional $_SERVER override for testing.
	 * @return bool
	 */
	public function isRequestSsl( ?array $server = null ): bool {
		$srv = $server ?? $_SERVER;

		if ( $server === null && function_exists( 'is_ssl' ) && is_ssl() ) {
			return true;
		}

		if ( isset( $srv['HTTPS'] ) && ( strtolower( (string) $srv['HTTPS'] ) === 'on' || (string) $srv['HTTPS'] === '1' ) ) {
			return true;
		}

		if ( isset( $srv['SERVER_PORT'] ) && (int) $srv['SERVER_PORT'] === 443 ) {
			return true;
		}

		if ( isset( $srv['HTTP_X_FORWARDED_PROTO'] ) ) {
			$protos = array_map( 'trim', explode( ',', strtolower( (string) $srv['HTTP_X_FORWARDED_PROTO'] ) ) );
			if ( in_array( 'https', $protos, true ) ) {
				return true;
			}
		}

		if ( isset( $srv['HTTP_X_FORWARDED_SSL'] ) && strtolower( (string) $srv['HTTP_X_FORWARDED_SSL'] ) === 'on' ) {
			return true;
		}

		if ( isset( $srv['HTTP_CF_VISITOR'] ) ) {
			$visitor = json_decode( (string) $srv['HTTP_CF_VISITOR'], true );
			if ( is_array( $visitor ) && isset( $visitor['scheme'] ) && strtolower( (string) $visitor['scheme'] ) === 'https' ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Detect proxy / Cloudflare environment from request headers.
	 *
	 * @param array<string, mixed>|null $server Optional $_SERVER override.
	 * @return string
	 */
	public function detectProxy( ?array $server = null ): string {
		$srv = $server ?? $_SERVER;

		if ( ! empty( $srv['HTTP_CF_RAY'] ) || ! empty( $srv['HTTP_CF_VISITOR'] ) ) {
			return 'Cloudflare';
		}
		if ( ! empty( $srv['HTTP_X_FORWARDED_PROTO'] ) || ! empty( $srv['HTTP_X_FORWARDED_FOR'] ) ) {
			return 'Reverse Proxy';
		}
		return 'Direct Server';
	}

	/**
	 * Perform safe 301 redirect from HTTP to HTTPS.
	 *
	 * @return void
	 */
	public function maybeRedirectToHttps(): void {
		if ( $this->isKillSwitchActive() || $this->isRequestSsl() ) {
			return;
		}

		if ( php_sapi_name() === 'cli' || wp_doing_ajax() || wp_doing_cron() ) {
			return;
		}

		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return;
		}

		$host = isset( $_SERVER['HTTP_HOST'] ) ? (string) $_SERVER['HTTP_HOST'] : '';
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? (string) $_SERVER['REQUEST_URI'] : '/';

		// Prevent open redirect / host header injection.
		$bareHost = strtolower( (string) preg_replace( '/:\d+$/', '', $host ) );
		if ( $bareHost === '' || ! OptionsManager::isValidDomain( $bareHost ) ) {
			return;
		}

		$target = 'https://' . $host . $uri;
		wp_redirect( $target, 301, 'SSLKit' );
		exit;
	}

	/**
	 * Start output buffer for mixed-content replacement.
	 *
	 * @return void
	 */
	public function startBuffer(): void {
		ob_start( array( $this, 'filterBuffer' ) );
	}

	/**
	 * Safely rewrite insecure http:// asset URLs to https:// in HTML responses.
	 *
	 * @param string $buffer  Raw HTML output.
	 * @param string $homeUrl Optional home URL override for testing.
	 * @return string
	 */
	public function filterBuffer( string $buffer, string $homeUrl = '' ): string {
		if ( $buffer === '' ) {
			return $buffer;
		}

		$trimmed = ltrim( $buffer );
		// Skip XML feeds, sitemaps, and JSON responses.
		if (
			strpos( $trimmed, '<?xml' ) === 0 ||
			strpos( $trimmed, '{' ) === 0 ||
			strpos( $trimmed, '[' ) === 0
		) {
			return $buffer;
		}

		if ( $homeUrl === '' && function_exists( 'home_url' ) ) {
			$homeUrl = (string) home_url();
		}

		if ( $homeUrl !== '' ) {
			$httpHome    = (string) preg_replace( '#^https://#i', 'http://', rtrim( $homeUrl, '/' ) );
			$httpNoWww   = str_replace( '://www.', '://', $httpHome );
			$httpYesWww  = str_replace( '://', '://www.', $httpNoWww );
			$escapedHttp = str_replace( '/', '\/', $httpNoWww );

			$search = array(
				$httpYesWww,
				$httpNoWww,
				$escapedHttp,
			);
			$replace = array(
				str_replace( 'http://', 'https://', $httpYesWww ),
				str_replace( 'http://', 'https://', $httpNoWww ),
				str_replace( 'http:\/\/', 'https:\/\/', $escapedHttp ),
			);

			$buffer = str_replace( $search, $replace, $buffer );
		}

		// Upgrade insecure src attributes, CSS url(), stylesheet/icon links, og:image, and form actions.
		$patterns = array(
			'/(<(?:img|script|iframe|source|audio|video|embed)\b[^>]*?\bsrc=[\'"])http:\/\//i',
			'/(<link\b[^>]*?\bhref=[\'"])http:\/\//i',
			'/(<meta\b[^>]*?property=[\'"]og:image[\'"][^>]*?\bcontent=[\'"])http:\/\//i',
			'/(<form\b[^>]*?\baction=[\'"])http:\/\//i',
			'/(url\(\s*[\'"]?)http:\/\//i',
		);

		$buffer = (string) preg_replace( $patterns, '$1https://', $buffer );

		// Handle srcset attributes containing multiple image URLs.
		$buffer = (string) preg_replace_callback(
			'/(<img\b[^>]*?\bsrcset=[\'"])([^\'"]+)([\'"])/i',
			static function ( array $matches ): string {
				return $matches[1] . str_ireplace( 'http://', 'https://', $matches[2] ) . $matches[3];
			},
			$buffer
		);

		return $buffer;
	}

	/**
	 * Clean Apache .htaccess snippet for server-level 301 redirects.
	 *
	 * @return string
	 */
	public static function getHtaccessSnippet(): string {
		return implode(
			"\n",
			array(
				'# BEGIN SSLKit Force HTTPS',
				'<IfModule mod_rewrite.c>',
				'RewriteEngine On',
				'RewriteCond %{HTTPS} !=on',
				'RewriteCond %{HTTP:X-Forwarded-Proto} !https [NC]',
				'RewriteCond %{HTTP:CF-Visitor} !"scheme":"https" [NC]',
				'RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]',
				'</IfModule>',
				'# END SSLKit Force HTTPS',
			)
		);
	}
}
