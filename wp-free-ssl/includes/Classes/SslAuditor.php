<?php
/**
 * 4-Layer Live SSL Health Audit & Pre-flight HTTPS reachability checker.
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SslAuditor {

	/**
	 * Run complete 4-layer SSL health audit (cached for 5 minutes unless forced).
	 *
	 * @param bool $forceRefresh Skip transient cache when true.
	 * @return array<string, mixed>
	 */
	public function runAudit( bool $forceRefresh = false ): array {
		if ( ! $forceRefresh && function_exists( 'get_transient' ) ) {
			$cached = get_transient( OptionsManager::LAST_AUDIT_TRANSIENT );
			if ( is_array( $cached ) && isset( $cached['layers'] ) ) {
				return $cached;
			}
		}

		$settings     = OptionsManager::getAll();
		$httpsManager = new HttpsManager();
		$homeUrl      = (string) home_url();
		$siteUrl      = (string) site_url();
		$domain       = (string) parse_url( $homeUrl, PHP_URL_HOST );
		$bareDomain   = (string) preg_replace( '/^www\./i', '', strtolower( $domain ) );

		$certLayer = $this->auditCertificate( $domain !== '' ? $domain : $bareDomain );
		$preflight = $this->preflightHttpsCheck( $domain !== '' ? $domain : $bareDomain );

		$responseHtml    = $preflight['body'] ?? '';
		$responseHeaders = $preflight['headers'] ?? array();
		$duplicateHeaders = $preflight['duplicateHeaders'] ?? array();

		// Fallback to current home URL when HTTPS isn't reachable yet (e.g., local HTTP dev).
		if ( $responseHtml === '' && empty( $preflight['reachable'] ) ) {
			$fallback = wp_remote_get(
				$homeUrl,
				array(
					'timeout'     => 8,
					'sslverify'   => false,
					'redirection' => 3,
				)
			);
			if ( ! is_wp_error( $fallback ) ) {
				$responseHtml     = (string) wp_remote_retrieve_body( $fallback );
				$rawFallbackHdrs  = wp_remote_retrieve_headers( $fallback );
				$responseHeaders  = $this->normalizeHeaders( $rawFallbackHdrs );
				$duplicateHeaders = $this->findDuplicateSecurityHeaders( $rawFallbackHdrs );
			}
		}

		$redirectInfo = $this->auditHttpRedirect( $domain !== '' ? $domain : $bareDomain );
		$httpsLayer   = $this->auditHttps( $homeUrl, $siteUrl, $settings, $preflight, $httpsManager, $certLayer, $redirectInfo );
		$mixedLayer   = $this->auditMixedContent( $responseHtml, $settings );
		$headersLayer = $this->auditSecurityHeaders( $responseHeaders, $duplicateHeaders );

		$overall = 'healthy';
		if ( $certLayer['status'] === 'fail' || $httpsLayer['status'] === 'fail' ) {
			$overall = 'critical';
		} elseif (
			$certLayer['status'] === 'warn' ||
			$httpsLayer['status'] === 'warn' ||
			$mixedLayer['status'] === 'warn' ||
			$headersLayer['status'] === 'warn'
		) {
			$overall = 'attention';
		}

		$result = array(
			'domain'        => $bareDomain,
			'fullHost'      => $domain,
			'homeUrl'       => $homeUrl,
			'overallStatus' => $overall,
			'proxy'         => $httpsManager->detectProxy(),
			'checkedAt'     => gmdate( 'c' ),
			'layers'        => array(
				'certificate'     => $certLayer,
				'https'           => $httpsLayer,
				'mixedContent'    => $mixedLayer,
				'securityHeaders' => $headersLayer,
			),
		);

		if ( function_exists( 'set_transient' ) ) {
			set_transient( OptionsManager::LAST_AUDIT_TRANSIENT, $result, 5 * MINUTE_IN_SECONDS );
		}

		return $result;
	}

	/**
	 * Layer 1: Inspect live peer TLS certificate.
	 *
	 * @param string $domain Hostname to connect to.
	 * @return array<string, mixed>
	 */
	public function auditCertificate( string $domain ): array {
		$domain = strtolower( trim( $domain ) );
		if ( $domain === '' ) {
			return array(
				'status'        => 'fail',
				'title'         => 'SSL Certificate',
				'badge'         => 'Missing',
				'detail'        => 'Could not determine your site domain.',
				'isValid'       => false,
				'issuer'        => '',
				'subject'       => '',
				'validFrom'     => null,
				'validTo'       => null,
				'daysRemaining' => null,
				'sans'          => array(),
				'tlsProtocol'   => '',
				'tlsCipher'     => '',
				'tlsDeprecated' => false,
				'chainLength'   => 0,
				'chainComplete' => false,
			);
		}

		$context = stream_context_create(
			array(
				'ssl' => array(
					'capture_peer_cert'       => true,
					'capture_peer_cert_chain' => true,
					'verify_peer'             => true,
					'verify_peer_name'        => true,
					'SNI_enabled'             => true,
					'peer_name'               => $domain,
				),
			)
		);

		$errno  = 0;
		$errstr = '';
		$socket = @stream_socket_client(
			'ssl://' . $domain . ':443',
			$errno,
			$errstr,
			8,
			STREAM_CLIENT_CONNECT,
			$context
		);

		$verified = true;
		if ( ! $socket ) {
			// Retry without peer verification so we can report expired/self-signed cert details.
			$fallbackCtx = stream_context_create(
				array(
					'ssl' => array(
						'capture_peer_cert'       => true,
						'capture_peer_cert_chain' => true,
						'verify_peer'             => false,
						'verify_peer_name'        => false,
						'SNI_enabled'             => true,
						'peer_name'               => $domain,
					),
				)
			);
			$socket = @stream_socket_client(
				'ssl://' . $domain . ':443',
				$errno,
				$errstr,
				8,
				STREAM_CLIENT_CONNECT,
				$fallbackCtx
			);
			$verified = false;
		}

		if ( ! $socket ) {
			return array(
				'status'        => 'fail',
				'title'         => 'SSL Certificate',
				'badge'         => 'Not Found',
				'detail'        => 'No active SSL certificate detected on port 443. Generate a free Let\'s Encrypt certificate or enable SSL in your hosting panel.',
				'isValid'       => false,
				'issuer'        => '',
				'subject'       => '',
				'validFrom'     => null,
				'validTo'       => null,
				'daysRemaining' => null,
				'sans'          => array(),
				'tlsProtocol'   => '',
				'tlsCipher'     => '',
				'tlsDeprecated' => false,
				'chainLength'   => 0,
				'chainComplete' => false,
			);
		}

		$params = stream_context_get_params( $socket );
		$meta   = stream_get_meta_data( $socket );
		fclose( $socket );

		$crypto        = isset( $meta['crypto'] ) && is_array( $meta['crypto'] ) ? $meta['crypto'] : array();
		$tlsProtocol   = (string) ( $crypto['protocol'] ?? '' );
		$tlsCipher     = (string) ( $crypto['cipher_name'] ?? '' );
		$tlsDeprecated = in_array( strtoupper( $tlsProtocol ), array( 'TLSV1', 'TLSV1.0', 'TLSV1.1', 'SSLV2', 'SSLV3' ), true );
		$chainArr      = isset( $params['options']['ssl']['peer_certificate_chain'] ) && is_array( $params['options']['ssl']['peer_certificate_chain'] )
			? $params['options']['ssl']['peer_certificate_chain']
			: array();
		$chainLength   = count( $chainArr );
		$chainComplete = $verified && ( $chainLength === 0 || $chainLength >= 2 );

		$certRes = $params['options']['ssl']['peer_certificate'] ?? null;
		if ( ! $certRes ) {
			return array(
				'status'        => 'fail',
				'title'         => 'SSL Certificate',
				'badge'         => 'Unreadable',
				'detail'        => 'Connected to port 443, but could not read the SSL certificate.',
				'isValid'       => false,
				'issuer'        => '',
				'subject'       => '',
				'validFrom'     => null,
				'validTo'       => null,
				'daysRemaining' => null,
				'sans'          => array(),
				'tlsProtocol'   => $tlsProtocol,
				'tlsCipher'     => $tlsCipher,
				'tlsDeprecated' => $tlsDeprecated,
				'chainLength'   => $chainLength,
				'chainComplete' => false,
			);
		}

		$info = openssl_x509_parse( $certRes );
		if ( ! is_array( $info ) ) {
			return array(
				'status'        => 'fail',
				'title'         => 'SSL Certificate',
				'badge'         => 'Invalid',
				'detail'        => 'Unable to parse the installed SSL certificate.',
				'isValid'       => false,
				'issuer'        => '',
				'subject'       => '',
				'validFrom'     => null,
				'validTo'       => null,
				'daysRemaining' => null,
				'sans'          => array(),
				'tlsProtocol'   => $tlsProtocol,
				'tlsCipher'     => $tlsCipher,
				'tlsDeprecated' => $tlsDeprecated,
				'chainLength'   => $chainLength,
				'chainComplete' => false,
			);
		}

		$issuer        = (string) ( $info['issuer']['O'] ?? $info['issuer']['CN'] ?? 'Unknown CA' );
		$subject       = (string) ( $info['subject']['CN'] ?? $domain );
		$validFromTime = (int) ( $info['validFrom_time_t'] ?? 0 );
		$validToTime   = (int) ( $info['validTo_time_t'] ?? 0 );
		$daysRemaining = (int) floor( ( $validToTime - time() ) / 86400 );
		$sans          = self::parseSans( (string) ( $info['extensions']['subjectAltName'] ?? '' ) );
		$isValid       = $verified && $validToTime > time() && $validFromTime <= time();

		if ( ! $verified && $validToTime > time() ) {
			return array(
				'status'        => 'warn',
				'title'         => 'SSL Certificate',
				'badge'         => 'Untrusted',
				'detail'        => sprintf( 'Certificate issued by %s is not trusted by browsers (self-signed or hostname mismatch).', $issuer ),
				'isValid'       => false,
				'issuer'        => $issuer,
				'subject'       => $subject,
				'validFrom'     => $validFromTime ? gmdate( 'Y-m-d', $validFromTime ) : null,
				'validTo'       => $validToTime ? gmdate( 'Y-m-d', $validToTime ) : null,
				'daysRemaining' => $daysRemaining,
				'sans'          => $sans,
				'tlsProtocol'   => $tlsProtocol,
				'tlsCipher'     => $tlsCipher,
				'tlsDeprecated' => $tlsDeprecated,
				'chainLength'   => $chainLength,
				'chainComplete' => false,
			);
		}

		if ( $daysRemaining <= 0 ) {
			$status = 'fail';
			$badge  = 'Expired';
			$detail = sprintf( 'Your SSL certificate from %s expired on %s.', $issuer, gmdate( 'M j, Y', $validToTime ) );
		} elseif ( $daysRemaining <= 14 ) {
			$status = 'warn';
			$badge  = $daysRemaining . 'd left';
			$detail = sprintf( 'Issued by %s — expires in %d day%s (%s). Renew soon.', $issuer, $daysRemaining, $daysRemaining === 1 ? '' : 's', gmdate( 'M j, Y', $validToTime ) );
		} else {
			$status = 'pass';
			$badge  = $daysRemaining . 'd left';
			$detail = sprintf( 'Valid certificate issued by %s — expires %s (%d days remaining).', $issuer, gmdate( 'M j, Y', $validToTime ), $daysRemaining );
		}

		$notes = array();
		if ( $tlsDeprecated ) {
			$notes[] = sprintf( 'deprecated %s detected (upgrade to TLS 1.2/1.3)', $tlsProtocol );
			if ( $status === 'pass' ) {
				$status = 'warn';
			}
		}
		if ( $verified && $chainLength === 1 ) {
			$notes[] = 'intermediate CA certificate missing from chain (may fail on mobile browsers)';
			if ( $status === 'pass' ) {
				$status = 'warn';
			}
		}
		if ( ! empty( $notes ) ) {
			$detail .= ' Note: ' . implode( '; ', $notes ) . '.';
		}

		return array(
			'status'        => $status,
			'title'         => 'SSL Certificate',
			'badge'         => $badge,
			'detail'        => $detail,
			'isValid'       => $isValid,
			'issuer'        => $issuer,
			'subject'       => $subject,
			'validFrom'     => $validFromTime ? gmdate( 'Y-m-d', $validFromTime ) : null,
			'validTo'       => $validToTime ? gmdate( 'Y-m-d', $validToTime ) : null,
			'daysRemaining' => $daysRemaining,
			'sans'          => $sans,
			'tlsProtocol'   => $tlsProtocol,
			'tlsCipher'     => $tlsCipher,
			'tlsDeprecated' => $tlsDeprecated,
			'chainLength'   => $chainLength,
			'chainComplete' => $chainComplete,
		);
	}

	/**
	 * Pre-flight HTTPS reachability check used before enabling Force HTTPS.
	 *
	 * @param string $domain Hostname.
	 * @return array<string, mixed>
	 */
	public function preflightHttpsCheck( string $domain ): array {
		$domain = strtolower( trim( $domain ) );
		if ( $domain === '' ) {
			return array(
				'reachable'  => false,
				'statusCode' => 0,
				'error'      => 'Empty domain.',
				'body'       => '',
				'headers'    => array(),
			);
		}

		$response = wp_remote_get(
			'https://' . $domain . '/',
			array(
				'timeout'     => 10,
				'sslverify'   => true,
				'redirection' => 3,
				'headers'     => array( 'User-Agent' => 'SSLKit-HealthCheck/2.0' ),
			)
		);

		if ( is_wp_error( $response ) ) {
			return array(
				'reachable'  => false,
				'statusCode' => 0,
				'error'      => $response->get_error_message(),
				'body'       => '',
				'headers'    => array(),
			);
		}

		$code    = (int) wp_remote_retrieve_response_code( $response );
		$rawHdrs = wp_remote_retrieve_headers( $response );
		return array(
			'reachable'        => $code >= 200 && $code < 400,
			'statusCode'       => $code,
			'error'            => '',
			'body'             => (string) wp_remote_retrieve_body( $response ),
			'headers'          => $this->normalizeHeaders( $rawHdrs ),
			'duplicateHeaders' => $this->findDuplicateSecurityHeaders( $rawHdrs ),
		);
	}

	/**
	 * Inspect HTTP -> HTTPS redirect status without following redirects (301 vs 302).
	 *
	 * @param string $domain Hostname.
	 * @return array{redirectCode: int, redirectTarget: string, redirectsToHttps: bool, isPermanent: bool}
	 */
	public function auditHttpRedirect( string $domain ): array {
		$domain = strtolower( trim( $domain ) );
		if ( $domain === '' ) {
			return array(
				'redirectCode'     => 0,
				'redirectTarget'   => '',
				'redirectsToHttps' => false,
				'isPermanent'      => false,
			);
		}

		$response = wp_remote_get(
			'http://' . $domain . '/',
			array(
				'timeout'     => 6,
				'redirection' => 0,
				'headers'     => array( 'User-Agent' => 'SSLKit-HealthCheck/2.0' ),
			)
		);

		if ( is_wp_error( $response ) ) {
			return array(
				'redirectCode'     => 0,
				'redirectTarget'   => '',
				'redirectsToHttps' => false,
				'isPermanent'      => false,
			);
		}

		$code     = (int) wp_remote_retrieve_response_code( $response );
		$location = (string) wp_remote_retrieve_header( $response, 'location' );
		$toHttps  = $code >= 300 && $code < 400 && stripos( $location, 'https://' ) === 0;

		return array(
			'redirectCode'     => $code,
			'redirectTarget'   => $location,
			'redirectsToHttps' => $toHttps,
			'isPermanent'      => $toHttps && in_array( $code, array( 301, 308 ), true ),
		);
	}

	/**
	 * Check HSTS Preload list eligibility against current settings, cert, and redirect status.
	 *
	 * @param array<string, mixed> $settings     Plugin settings.
	 * @param array<string, mixed> $certLayer    Layer 1 certificate result.
	 * @param array<string, mixed> $redirectInfo Redirect audit result.
	 * @return array{eligible: bool, issues: array<int, string>}
	 */
	public static function checkHstsPreloadEligibility( array $settings, array $certLayer, array $redirectInfo = array() ): array {
		$issues = array();

		if ( empty( $certLayer['isValid'] ) ) {
			$issues[] = 'Valid TLS certificate required.';
		}
		if ( ! empty( $redirectInfo ) && empty( $redirectInfo['isPermanent'] ) ) {
			$issues[] = 'HTTP must redirect permanently (301) to HTTPS.';
		}
		if ( empty( $settings['hsts_enabled'] ) ) {
			$issues[] = 'HSTS must be enabled.';
		}
		$maxAge = isset( $settings['hsts_max_age'] ) ? (int) $settings['hsts_max_age'] : 0;
		if ( $maxAge < 31536000 ) {
			$issues[] = 'HSTS max-age must be at least 1 year (31536000 seconds).';
		}
		if ( empty( $settings['hsts_include_subdomains'] ) ) {
			$issues[] = 'includeSubDomains directive must be enabled.';
		}
		if ( empty( $settings['hsts_preload'] ) ) {
			$issues[] = 'preload directive must be enabled.';
		}

		return array(
			'eligible' => empty( $issues ),
			'issues'   => $issues,
		);
	}

	/**
	 * Layer 2: Evaluate HTTPS URLs, Force HTTPS, redirect quality, and reverse-proxy configuration.
	 *
	 * @param string               $homeUrl      Home URL.
	 * @param string               $siteUrl      Site URL.
	 * @param array<string, mixed> $settings     Plugin settings.
	 * @param array<string, mixed> $preflight    Pre-flight check result.
	 * @param HttpsManager         $httpsManager HttpsManager instance.
	 * @param array<string, mixed> $certLayer    Certificate layer result.
	 * @param array<string, mixed> $redirectInfo HTTP->HTTPS redirect audit result.
	 * @return array<string, mixed>
	 */
	private function auditHttps(
		string $homeUrl,
		string $siteUrl,
		array $settings,
		array $preflight,
		HttpsManager $httpsManager,
		array $certLayer = array(),
		array $redirectInfo = array()
	): array {
		$forceEnabled = ! empty( $settings['force_https'] );
		$isHomeHttps  = stripos( $homeUrl, 'https://' ) === 0;
		$isSiteHttps  = stripos( $siteUrl, 'https://' ) === 0;
		$reachable    = ! empty( $preflight['reachable'] );
		$proxy        = $httpsManager->detectProxy();
		$killSwitch   = $httpsManager->isKillSwitchActive();
		$hstsPreload  = self::checkHstsPreloadEligibility( $settings, $certLayer, $redirectInfo );

		if ( $killSwitch ) {
			return array(
				'status'            => 'warn',
				'title'             => 'HTTPS & Redirects',
				'badge'             => 'Kill-Switch',
				'detail'            => 'WPSSL_DISABLE_HTTPS is active in wp-config.php — HTTPS redirects are temporarily paused.',
				'forceHttpsEnabled' => $forceEnabled,
				'httpsReachable'    => $reachable,
				'isHomeHttps'       => $isHomeHttps,
				'proxy'             => $proxy,
				'httpRedirect'      => $redirectInfo,
				'hstsPreload'       => $hstsPreload,
			);
		}

		if ( ! $reachable ) {
			return array(
				'status'            => 'warn',
				'title'             => 'HTTPS & Redirects',
				'badge'             => 'Unreachable',
				'detail'            => 'Could not verify HTTPS response from your site root. Ensure your SSL certificate is active before forcing HTTPS.',
				'forceHttpsEnabled' => $forceEnabled,
				'httpsReachable'    => false,
				'isHomeHttps'       => $isHomeHttps,
				'proxy'             => $proxy,
				'httpRedirect'      => $redirectInfo,
				'hstsPreload'       => $hstsPreload,
			);
		}

		$redirectNote = '';
		if ( ! empty( $redirectInfo['redirectCode'] ) && ! empty( $redirectInfo['redirectsToHttps'] ) && empty( $redirectInfo['isPermanent'] ) ) {
			$redirectNote = sprintf( ' Note: HTTP currently uses a temporary %d redirect — switch to 301 for SEO.', (int) $redirectInfo['redirectCode'] );
		}

		if ( $forceEnabled && $isHomeHttps && $isSiteHttps ) {
			return array(
				'status'            => $redirectNote !== '' ? 'warn' : 'pass',
				'title'             => 'HTTPS & Redirects',
				'badge'             => $redirectNote !== '' ? '302 Temp' : 'Enforced',
				'detail'            => sprintf( 'HTTPS is active and 301 redirection is enabled (%s detected).%s', $proxy, $redirectNote ),
				'forceHttpsEnabled' => true,
				'httpsReachable'    => true,
				'isHomeHttps'       => true,
				'proxy'             => $proxy,
				'httpRedirect'      => $redirectInfo,
				'hstsPreload'       => $hstsPreload,
			);
		}

		if ( $forceEnabled ) {
			return array(
				'status'            => 'pass',
				'title'             => 'HTTPS & Redirects',
				'badge'             => 'Redirect On',
				'detail'            => 'Force HTTPS redirection is active. Update WordPress Address / Site Address to https:// for best SEO.' . $redirectNote,
				'forceHttpsEnabled' => true,
				'httpsReachable'    => true,
				'isHomeHttps'       => $isHomeHttps,
				'proxy'             => $proxy,
				'httpRedirect'      => $redirectInfo,
				'hstsPreload'       => $hstsPreload,
			);
		}

		return array(
			'status'            => 'warn',
			'title'             => 'HTTPS & Redirects',
			'badge'             => 'Not Forced',
			'detail'            => 'HTTPS is reachable, but Force HTTPS redirection is turned off. Enable it to redirect all HTTP visitors safely.' . $redirectNote,
			'forceHttpsEnabled' => false,
			'httpsReachable'    => true,
			'isHomeHttps'       => $isHomeHttps,
			'proxy'             => $proxy,
			'httpRedirect'      => $redirectInfo,
			'hstsPreload'       => $hstsPreload,
		);
	}

	/**
	 * Layer 3: Scan HTML for insecure http:// subresource URLs (pure/testable).
	 *
	 * @param string               $html     Homepage HTML.
	 * @param array<string, mixed> $settings Plugin settings.
	 * @return array<string, mixed>
	 */
	public function auditMixedContent( string $html, array $settings ): array {
		$urls         = self::findInsecureUrlsInHtml( $html );
		$count        = count( $urls );
		$fixerEnabled = ! empty( $settings['mixed_content_fixer'] );

		if ( $count === 0 ) {
			return array(
				'status'       => 'pass',
				'title'        => 'Mixed Content',
				'badge'        => 'Clean',
				'detail'       => $fixerEnabled
					? 'No insecure http:// assets detected on your homepage (runtime fixer active).'
					: 'No insecure http:// assets detected on your homepage.',
				'count'        => 0,
				'sampleUrls'   => array(),
				'fixerEnabled' => $fixerEnabled,
			);
		}

		return array(
			'status'       => 'warn',
			'title'        => 'Mixed Content',
			'badge'        => $count . ' found',
			'detail'       => sprintf(
				'Found %d insecure http:// asset%s on your homepage.%s',
				$count,
				$count === 1 ? '' : 's',
				$fixerEnabled ? ' Runtime fixer is active — run Deep Scan to locate hardcoded URLs.' : ' Enable the runtime Mixed-Content Fixer.'
			),
			'count'        => $count,
			'sampleUrls'   => array_slice( $urls, 0, 5 ),
			'fixerEnabled' => $fixerEnabled,
		);
	}

	/**
	 * Layer 4: Inspect HTTP security headers, duplicates, and compute grade (pure/testable).
	 *
	 * @param array<string, mixed> $headers    HTTP response headers (array values flag duplicates).
	 * @param array<int, string>   $duplicates Optional list of duplicate header names detected before flattening.
	 * @return array<string, mixed>
	 */
	public function auditSecurityHeaders( array $headers, array $duplicates = array() ): array {
		$lower        = array();
		$dupDetected  = array_values( $duplicates );
		$coreKeyNames = array(
			'strict-transport-security' => 'HSTS',
			'x-content-type-options'    => 'X-Content-Type-Options',
			'x-frame-options'           => 'X-Frame-Options',
			'referrer-policy'           => 'Referrer-Policy',
			'permissions-policy'        => 'Permissions-Policy',
		);

		foreach ( $headers as $k => $v ) {
			$lk = strtolower( (string) $k );
			if ( is_array( $v ) && count( $v ) > 1 && isset( $coreKeyNames[ $lk ] ) && ! in_array( $coreKeyNames[ $lk ], $dupDetected, true ) ) {
				$dupDetected[] = $coreKeyNames[ $lk ];
			}
			$lower[ $lk ] = is_array( $v ) ? implode( ', ', $v ) : (string) $v;
		}

		$checks = array(
			'strict-transport-security' => array(
				'label'   => 'HSTS',
				'present' => ! empty( $lower['strict-transport-security'] ),
				'value'   => $lower['strict-transport-security'] ?? '',
			),
			'x-content-type-options'    => array(
				'label'   => 'X-Content-Type-Options',
				'present' => ! empty( $lower['x-content-type-options'] ),
				'value'   => $lower['x-content-type-options'] ?? '',
			),
			'x-frame-options'           => array(
				'label'   => 'X-Frame-Options',
				'present' => ! empty( $lower['x-frame-options'] ),
				'value'   => $lower['x-frame-options'] ?? '',
			),
			'referrer-policy'           => array(
				'label'   => 'Referrer-Policy',
				'present' => ! empty( $lower['referrer-policy'] ),
				'value'   => $lower['referrer-policy'] ?? '',
			),
			'permissions-policy'        => array(
				'label'   => 'Permissions-Policy',
				'present' => ! empty( $lower['permissions-policy'] ),
				'value'   => $lower['permissions-policy'] ?? '',
			),
		);

		$cspVal = $lower['content-security-policy'] ?? '';
		$extras = array(
			'upgradeInsecureRequests' => stripos( $cspVal, 'upgrade-insecure-requests' ) !== false,
			'coop'                    => $lower['cross-origin-opener-policy'] ?? '',
			'corp'                    => $lower['cross-origin-resource-policy'] ?? '',
		);

		$score   = 0;
		$missing = array();
		foreach ( $checks as $check ) {
			if ( $check['present'] ) {
				$score++;
			} else {
				$missing[] = $check['label'];
			}
		}

		$gradeMap = array(
			5 => 'A+',
			4 => 'A',
			3 => 'B',
			2 => 'C',
			1 => 'D',
			0 => 'F',
		);
		$grade  = $gradeMap[ $score ] ?? 'F';
		$detail = $score === 5
			? 'All 5 recommended HTTP security headers are active.'
			: sprintf( '%d of 5 recommended headers active. Missing: %s.', $score, implode( ', ', $missing ) );

		if ( ! empty( $dupDetected ) ) {
			$detail .= sprintf( ' Duplicate header(s) detected: %s (check Cloudflare or server config).', implode( ', ', $dupDetected ) );
		}

		return array(
			'status'     => ( $score >= 4 && empty( $dupDetected ) ) ? 'pass' : 'warn',
			'title'      => 'Security Headers',
			'badge'      => 'Grade ' . $grade,
			'detail'     => $detail,
			'grade'      => $grade,
			'score'      => $score,
			'missing'    => $missing,
			'duplicates' => $dupDetected,
			'headers'    => $checks,
			'extras'     => $extras,
		);
	}

	/**
	 * Extract insecure http:// subresource URLs from HTML markup.
	 *
	 * @param string $html HTML string.
	 * @return array<int, string>
	 */
	public static function findInsecureUrlsInHtml( string $html ): array {
		if ( $html === '' ) {
			return array();
		}

		$found    = array();
		$patterns = array(
			'/<(?:img|script|iframe|source|audio|video|embed)\b[^>]*?\bsrc=[\'"](http:\/\/[^\'"]+)[\'"]/i',
			'/<link\b[^>]*?\bhref=[\'"](http:\/\/[^\'"]+)[\'"]/i',
			'/url\(\s*[\'"]?(http:\/\/[^\'")\s]+)[\'"]?\s*\)/i',
		);

		foreach ( $patterns as $pattern ) {
			if ( preg_match_all( $pattern, $html, $matches ) ) {
				foreach ( $matches[1] as $url ) {
					$url = trim( $url );
					// Skip XML/SVG namespace URIs and localhost.
					if ( stripos( $url, 'http://www.w3.org/' ) === 0 || stripos( $url, 'http://schema.org' ) === 0 ) {
						continue;
					}
					if ( ! in_array( $url, $found, true ) ) {
						$found[] = $url;
					}
				}
			}
		}

		return $found;
	}

	/**
	 * Parse Subject Alternative Names extension string.
	 *
	 * @param string $sanString Raw openssl subjectAltName string.
	 * @return array<int, string>
	 */
	public static function parseSans( string $sanString ): array {
		if ( $sanString === '' ) {
			return array();
		}
		$sans = array();
		foreach ( explode( ',', $sanString ) as $part ) {
			$part = trim( $part );
			if ( stripos( $part, 'DNS:' ) === 0 ) {
				$sans[] = substr( $part, 4 );
			}
		}
		return $sans;
	}

	/**
	 * Normalize WP HTTP response headers into an associative array.
	 *
	 * @param mixed $headers WP header object or array.
	 * @return array<string, string>
	 */
	private function normalizeHeaders( $headers ): array {
		if ( is_object( $headers ) && method_exists( $headers, 'getAll' ) ) {
			$headers = $headers->getAll();
		}
		if ( ! is_array( $headers ) ) {
			return array();
		}
		$out = array();
		foreach ( $headers as $key => $val ) {
			$out[ strtolower( (string) $key ) ] = is_array( $val ) ? implode( ', ', $val ) : (string) $val;
		}
		return $out;
	}

	/**
	 * Detect core security headers returned multiple times in raw WP HTTP headers.
	 *
	 * @param mixed $headers WP header object or array.
	 * @return array<int, string>
	 */
	private function findDuplicateSecurityHeaders( $headers ): array {
		if ( is_object( $headers ) && method_exists( $headers, 'getAll' ) ) {
			$headers = $headers->getAll();
		}
		if ( ! is_array( $headers ) ) {
			return array();
		}
		$watched = array(
			'strict-transport-security' => 'HSTS',
			'x-content-type-options'    => 'X-Content-Type-Options',
			'x-frame-options'           => 'X-Frame-Options',
			'referrer-policy'           => 'Referrer-Policy',
			'permissions-policy'        => 'Permissions-Policy',
		);
		$dups = array();
		foreach ( $headers as $key => $val ) {
			$lk = strtolower( (string) $key );
			if ( isset( $watched[ $lk ] ) && is_array( $val ) && count( $val ) > 1 ) {
				$dups[] = $watched[ $lk ];
			}
		}
		return $dups;
	}
}
