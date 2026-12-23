<?php
/**
 * Quiet WordPress Site Health check for SSL certificate status.
 *
 * Strictly zero upsells, zero pricing, zero Pro nags.
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SiteHealth {

	/**
	 * Register Site Health test hook.
	 *
	 * @return void
	 */
	public function registerHooks(): void {
		add_filter( 'site_status_tests', array( $this, 'registerTest' ) );
	}

	/**
	 * Add SSLKit direct test to Site Health.
	 *
	 * @param array<string, mixed> $tests Existing Site Health tests.
	 * @return array<string, mixed>
	 */
	public function registerTest( array $tests ): array {
		$tests['direct']['sslkit_ssl_health'] = array(
			'label' => 'SSL Certificate & HTTPS Health',
			'test'  => array( $this, 'runTest' ),
		);
		return $tests;
	}

	/**
	 * Execute the Site Health SSL check using cached audit (or fresh audit if missing).
	 *
	 * @return array<string, mixed>
	 */
	public function runTest(): array {
		$auditor = new SslAuditor();
		$audit   = $auditor->runAudit( false );
		$cert    = $audit['layers']['certificate'] ?? array();
		$https   = $audit['layers']['https'] ?? array();
		$days    = isset( $cert['daysRemaining'] ) ? (int) $cert['daysRemaining'] : null;
		$url     = admin_url( 'admin.php?page=wp-free-ssl.php' );

		$isValid = ! empty( $cert['isValid'] );
		$tlsDep  = ! empty( $cert['tlsDeprecated'] );

		if ( ! $isValid || ( $days !== null && $days <= 0 ) ) {
			return array(
				'label'       => 'Your SSL certificate is missing or expired',
				'status'      => 'critical',
				'badge'       => array(
					'label' => 'Security',
					'color' => 'red',
				),
				'description' => '<p>' . esc_html( (string) ( $cert['detail'] ?? 'No valid TLS certificate was detected on port 443.' ) ) . '</p>',
				'actions'     => '<p><a href="' . esc_url( $url ) . '">Review SSL status in SSLKit</a></p>',
				'test'        => 'sslkit_ssl_health',
			);
		}

		if ( ( $days !== null && $days <= 14 ) || $tlsDep || empty( $https['forceHttpsEnabled'] ) ) {
			$notes = array();
			if ( $days !== null && $days <= 14 ) {
				$notes[] = sprintf( 'Your SSL certificate expires in %d day%s.', $days, $days === 1 ? '' : 's' );
			}
			if ( $tlsDep ) {
				$notes[] = 'Your server negotiated a deprecated TLS version; consider enabling TLS 1.2 or 1.3.';
			}
			if ( empty( $https['forceHttpsEnabled'] ) ) {
				$notes[] = 'Force HTTPS redirection is currently disabled.';
			}

			return array(
				'label'       => 'Your HTTPS setup has minor recommendations',
				'status'      => 'recommended',
				'badge'       => array(
					'label' => 'Security',
					'color' => 'orange',
				),
				'description' => '<p>' . esc_html( implode( ' ', $notes ) ) . '</p>',
				'actions'     => '<p><a href="' . esc_url( $url ) . '">Review SSL settings</a></p>',
				'test'        => 'sslkit_ssl_health',
			);
		}

		$issuer = (string) ( $cert['issuer'] ?? 'a trusted CA' );
		$desc   = $days !== null
			? sprintf( 'Your SSL certificate from %s is valid for %d more days and HTTPS is enforced.', $issuer, $days )
			: 'Your SSL certificate is valid and HTTPS is enforced.';

		return array(
			'label'       => 'Your SSL certificate and HTTPS configuration look healthy',
			'status'      => 'good',
			'badge'       => array(
				'label' => 'Security',
				'color' => 'blue',
			),
			'description' => '<p>' . esc_html( $desc ) . '</p>',
			'actions'     => '',
			'test'        => 'sslkit_ssl_health',
		);
	}
}
