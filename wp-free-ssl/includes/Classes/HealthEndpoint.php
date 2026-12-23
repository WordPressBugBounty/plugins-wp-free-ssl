<?php
/**
 * Token-protected JSON Health Endpoint for agency monitoring tools (Pro).
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class HealthEndpoint {

	public const REST_NAMESPACE = 'sslkit/v1';

	public const REST_ROUTE = '/health';

	/**
	 * Register REST API route.
	 *
	 * @return void
	 */
	public function registerHooks(): void {
		add_action( 'rest_api_init', array( $this, 'registerRoute' ) );
	}

	/**
	 * Register GET /wp-json/sslkit/v1/health.
	 *
	 * @return void
	 */
	public function registerRoute(): void {
		if ( ! OptionsManager::isPro() ) {
			return;
		}

		register_rest_route(
			self::REST_NAMESPACE,
			self::REST_ROUTE,
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'handleRequest' ),
				'permission_callback' => array( $this, 'checkPermission' ),
			)
		);
	}

	/**
	 * Validate secret token via query param or X-SSLKit-Token header.
	 *
	 * @param \WP_REST_Request $request Incoming REST request.
	 * @return bool|\WP_Error
	 */
	public function checkPermission( $request ) {
		$settings = OptionsManager::getAll();
		if ( empty( $settings['health_endpoint_enabled'] ) ) {
			return new \WP_Error( 'sslkit_endpoint_disabled', 'Health endpoint is disabled.', array( 'status' => 403 ) );
		}

		$expected = (string) ( $settings['health_endpoint_token'] ?? '' );
		if ( strlen( $expected ) < 16 ) {
			return new \WP_Error( 'sslkit_token_missing', 'Health endpoint token is not configured.', array( 'status' => 403 ) );
		}

		$provided = (string) $request->get_header( 'X-SSLKit-Token' );
		if ( $provided === '' ) {
			$provided = (string) $request->get_param( 'token' );
		}

		if ( $provided === '' || ! hash_equals( $expected, $provided ) ) {
			return new \WP_Error( 'sslkit_invalid_token', 'Invalid health endpoint token.', array( 'status' => 401 ) );
		}

		return true;
	}

	/**
	 * Build JSON health payload.
	 *
	 * @return \WP_REST_Response|array<string, mixed>
	 */
	public function handleRequest() {
		$auditor = new SslAuditor();
		$audit   = $auditor->runAudit( false );
		$cert    = $audit['layers']['certificate'] ?? array();
		$https   = $audit['layers']['https'] ?? array();
		$headers = $audit['layers']['securityHeaders'] ?? array();
		$mixed   = $audit['layers']['mixedContent'] ?? array();

		$payload = array(
			'status'                 => $audit['overallStatus'] ?? 'unknown',
			'domain'                 => $audit['domain'] ?? '',
			'ssl_valid'              => ! empty( $cert['isValid'] ),
			'issuer'                 => $cert['issuer'] ?? '',
			'days_remaining'         => $cert['daysRemaining'] ?? null,
			'valid_to'               => $cert['validTo'] ?? null,
			'force_https'            => ! empty( $https['forceHttpsEnabled'] ),
			'mixed_content_count'    => (int) ( $mixed['count'] ?? 0 ),
			'security_headers_grade' => $headers['grade'] ?? 'F',
			'checked_at'             => $audit['checkedAt'] ?? gmdate( 'c' ),
		);

		return function_exists( 'rest_ensure_response' ) ? rest_ensure_response( $payload ) : $payload;
	}
}
