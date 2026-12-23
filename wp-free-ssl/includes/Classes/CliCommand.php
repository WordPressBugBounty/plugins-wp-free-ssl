<?php
/**
 * WP-CLI commands for SSLKit (`wp sslkit status|audit|revert`).
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CliCommand {

	/**
	 * Show concise SSLKit status summary.
	 *
	 * ## EXAMPLES
	 *
	 *     wp sslkit status
	 *
	 * @param array<int, string>    $args       Positional args.
	 * @param array<string, string> $assoc_args Associative flags.
	 * @return void
	 */
	public function status( array $args = array(), array $assoc_args = array() ): void {
		$settings = OptionsManager::getAll();
		$auditor  = new SslAuditor();
		$audit    = $auditor->runAudit( false );
		$cert     = $audit['layers']['certificate'] ?? array();
		$headers  = $audit['layers']['securityHeaders'] ?? array();

		$rows = array(
			array(
				'Field' => 'Domain',
				'Value' => (string) ( $audit['domain'] ?? '' ),
			),
			array(
				'Field' => 'Overall Status',
				'Value' => (string) ( $audit['overallStatus'] ?? 'unknown' ),
			),
			array(
				'Field' => 'SSL Valid',
				'Value' => ! empty( $cert['isValid'] ) ? 'Yes' : 'No',
			),
			array(
				'Field' => 'Issuer',
				'Value' => (string) ( $cert['issuer'] ?? 'Not detected' ),
			),
			array(
				'Field' => 'Days Remaining',
				'Value' => isset( $cert['daysRemaining'] ) && $cert['daysRemaining'] !== null ? (string) $cert['daysRemaining'] : 'N/A',
			),
			array(
				'Field' => 'TLS Protocol',
				'Value' => (string) ( ! empty( $cert['tlsProtocol'] ) ? $cert['tlsProtocol'] : 'N/A' ),
			),
			array(
				'Field' => 'Force HTTPS',
				'Value' => ! empty( $settings['force_https'] ) ? 'Enabled' : 'Disabled',
			),
			array(
				'Field' => 'Mixed-Content Fixer',
				'Value' => ! empty( $settings['mixed_content_fixer'] ) ? 'Enabled' : 'Disabled',
			),
			array(
				'Field' => 'Security Headers Grade',
				'Value' => (string) ( $headers['grade'] ?? 'F' ),
			),
		);

		\WP_CLI\Utils\format_items( 'table', $rows, array( 'Field', 'Value' ) );
	}

	/**
	 * Run a live 4-layer SSL health audit.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format (table or json).
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp sslkit audit
	 *     wp sslkit audit --format=json
	 *
	 * @param array<int, string>    $args       Positional args.
	 * @param array<string, string> $assoc_args Associative flags.
	 * @return void
	 */
	public function audit( array $args = array(), array $assoc_args = array() ): void {
		$format  = isset( $assoc_args['format'] ) ? (string) $assoc_args['format'] : 'table';
		$auditor = new SslAuditor();
		$audit   = $auditor->runAudit( true );

		if ( $format === 'json' ) {
			\WP_CLI::line( (string) wp_json_encode( $audit, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) );
			return;
		}

		$rows = array();
		foreach ( $audit['layers'] as $layer ) {
			$rows[] = array(
				'Layer'  => (string) ( $layer['title'] ?? '' ),
				'Status' => strtoupper( (string) ( $layer['status'] ?? '' ) ),
				'Badge'  => (string) ( $layer['badge'] ?? '' ),
				'Detail' => (string) ( $layer['detail'] ?? '' ),
			);
		}

		\WP_CLI\Utils\format_items( 'table', $rows, array( 'Layer', 'Status', 'Badge', 'Detail' ) );
	}

	/**
	 * Emergency recovery command: disables Force HTTPS, mixed-content fixer, HSTS, and removes .htaccess rules.
	 *
	 * ## OPTIONS
	 *
	 * [--revert-urls]
	 * : Also revert WordPress home and siteurl options from https:// to http:// (unless locked in wp-config.php).
	 *
	 * ## EXAMPLES
	 *
	 *     wp sslkit revert
	 *     wp sslkit revert --revert-urls
	 *
	 * @param array<int, string>    $args       Positional args.
	 * @param array<string, string> $assoc_args Associative flags.
	 * @return void
	 */
	public function revert( array $args = array(), array $assoc_args = array() ): void {
		OptionsManager::save(
			array(
				'force_https'          => false,
				'mixed_content_fixer'  => false,
				'mixed_content_admin'  => false,
				'hsts_enabled'         => false,
				'write_htaccess_rules' => false,
				'update_site_urls'     => false,
				'secure_auth_cookies'  => false,
			)
		);

		HtaccessManager::removeRules();
		delete_transient( OptionsManager::LAST_AUDIT_TRANSIENT );

		$revertUrls = ! empty( $assoc_args['revert-urls'] );
		if ( $revertUrls ) {
			if ( defined( 'WP_HOME' ) || defined( 'WP_SITEURL' ) ) {
				\WP_CLI::warning( 'WP_HOME or WP_SITEURL is defined in wp-config.php; URLs were not modified.' );
			} else {
				foreach ( array( 'home', 'siteurl' ) as $opt ) {
					$val = (string) get_option( $opt, '' );
					if ( stripos( $val, 'https://' ) === 0 ) {
						update_option( $opt, 'http://' . substr( $val, 8 ) );
					}
				}
				\WP_CLI::line( 'Reverted home and siteurl options to http://.' );
			}
		}

		\WP_CLI::success( 'SSLKit Force HTTPS, HSTS, mixed-content buffering, and managed .htaccess rules have been disabled.' );
	}
}
