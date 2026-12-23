<?php
/**
 * Safe HTTP security header injection.
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SecurityHeaders {

	/**
	 * Register header hooks.
	 *
	 * @return void
	 */
	public function registerHooks(): void {
		add_filter( 'wp_headers', array( $this, 'filterWpHeaders' ), 20 );
	}

	/**
	 * Inject configured security headers via WordPress wp_headers filter.
	 *
	 * @param array<string, string> $headers Existing headers.
	 * @return array<string, string>
	 */
	public function filterWpHeaders( array $headers ): array {
		$httpsManager = new HttpsManager();
		$settings     = OptionsManager::getAll();
		$isSsl        = $httpsManager->isRequestSsl();
		$isPro        = OptionsManager::isPro();

		$add = self::buildHeaders( $settings, $isSsl, $isPro );
		foreach ( $add as $name => $value ) {
			$headers[ $name ] = $value;
		}

		return $headers;
	}

	/**
	 * Pure header builder (safe to unit-test for both Free and Pro modes).
	 *
	 * @param array<string, mixed> $settings Plugin settings.
	 * @param bool                 $isSsl    Whether current request is over HTTPS.
	 * @param bool                 $isPro    Whether Pro license is active.
	 * @return array<string, string>
	 */
	public static function buildHeaders( array $settings, bool $isSsl, bool $isPro ): array {
		$headers = array();

		// Free: Basic HSTS & zero-risk upgrade-insecure-requests (only send over HTTPS).
		if ( $isSsl && ! empty( $settings['hsts_enabled'] ) ) {
			$maxAge = isset( $settings['hsts_max_age'] ) ? max( 300, (int) $settings['hsts_max_age'] ) : 31536000;
			$value  = 'max-age=' . $maxAge;
			if ( ! empty( $settings['hsts_include_subdomains'] ) ) {
				$value .= '; includeSubDomains';
			}
			if ( ! empty( $settings['hsts_preload'] ) && ! empty( $settings['hsts_include_subdomains'] ) && $maxAge >= 31536000 ) {
				$value .= '; preload';
			}
			$headers['Strict-Transport-Security'] = $value;
		}

		if ( $isSsl && ! empty( $settings['header_upgrade_insecure'] ) ) {
			$headers['Content-Security-Policy'] = 'upgrade-insecure-requests';
		}

		// Pro: Full safe HTTP security headers (no risky custom CSP).
		if ( $isPro ) {
			if ( ! empty( $settings['header_nosniff'] ) ) {
				$headers['X-Content-Type-Options'] = 'nosniff';
			}

			$xFrame = isset( $settings['header_x_frame'] ) ? (string) $settings['header_x_frame'] : 'off';
			if ( in_array( $xFrame, array( 'SAMEORIGIN', 'DENY' ), true ) ) {
				$headers['X-Frame-Options'] = $xFrame;
			}

			$referrer = isset( $settings['header_referrer_policy'] ) ? (string) $settings['header_referrer_policy'] : 'off';
			if ( in_array( $referrer, array( 'strict-origin-when-cross-origin', 'no-referrer' ), true ) ) {
				$headers['Referrer-Policy'] = $referrer;
			}

			if ( ! empty( $settings['header_permissions_policy'] ) ) {
				$preset = isset( $settings['header_permissions_preset'] ) ? (string) $settings['header_permissions_preset'] : 'standard';
				$policyMap = array(
					'standard' => 'geolocation=(), microphone=(), camera=()',
					'strict'   => 'geolocation=(), microphone=(), camera=(), payment=(), usb=(), interest-cohort=()',
					'minimal'  => 'camera=(), microphone=()',
				);
				$headers['Permissions-Policy'] = $policyMap[ $preset ] ?? $policyMap['standard'];
			}

			$coop = isset( $settings['header_coop'] ) ? (string) $settings['header_coop'] : 'off';
			if ( in_array( $coop, array( 'same-origin-allow-popups', 'same-origin' ), true ) ) {
				$headers['Cross-Origin-Opener-Policy'] = $coop;
			}

			$corp = isset( $settings['header_corp'] ) ? (string) $settings['header_corp'] : 'off';
			if ( in_array( $corp, array( 'same-origin', 'same-site', 'cross-origin' ), true ) ) {
				$headers['Cross-Origin-Resource-Policy'] = $corp;
			}
		}

		return $headers;
	}
}
