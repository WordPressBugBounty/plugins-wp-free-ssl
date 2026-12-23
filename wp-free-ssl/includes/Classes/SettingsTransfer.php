<?php
/**
 * Settings export/import, environment diagnostics, and printable client report builder.
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SettingsTransfer {

	/**
	 * Sensitive keys excluded from JSON export.
	 *
	 * @var array<int, string>
	 */
	private const REDACTED_KEYS = array(
		'health_endpoint_token',
		'expiry_alert_webhook',
	);

	/**
	 * Export sanitized settings without secrets.
	 *
	 * @return array<string, mixed>
	 */
	public static function exportSettings(): array {
		$settings = OptionsManager::getAll();
		foreach ( self::REDACTED_KEYS as $key ) {
			unset( $settings[ $key ] );
		}

		return array(
			'plugin'      => 'sslkit',
			'version'     => defined( 'SSLKIT_VERSION' ) ? SSLKIT_VERSION : '2.0.0',
			'exported_at' => gmdate( 'c' ),
			'settings'    => $settings,
		);
	}

	/**
	 * Validate and import exported settings payload.
	 *
	 * @param array<string, mixed> $payload Decoded JSON payload.
	 * @return array{success: bool, message: string, settings?: array<string, mixed>}
	 */
	public static function importSettings( array $payload ): array {
		$raw = isset( $payload['settings'] ) && is_array( $payload['settings'] ) ? $payload['settings'] : $payload;
		if ( empty( $raw ) || ! is_array( $raw ) ) {
			return array(
				'success' => false,
				'message' => 'Invalid settings JSON file.',
			);
		}

		// Never allow imported JSON to overwrite existing secret endpoint tokens.
		foreach ( self::REDACTED_KEYS as $key ) {
			unset( $raw[ $key ] );
		}

		$saved = OptionsManager::save( $raw );
		delete_transient( OptionsManager::LAST_AUDIT_TRANSIENT );

		return array(
			'success'  => true,
			'message'  => 'Settings imported successfully.',
			'settings' => $saved,
		);
	}

	/**
	 * Gather server & SSL environment diagnostics.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public static function getEnvironmentDiagnostics(): array {
		$httpsManager = new HttpsManager();
		$cpanel       = new CpanelInstaller();
		$wellKnown    = rtrim( ABSPATH, '/\\' ) . DIRECTORY_SEPARATOR . '.well-known';
		$keysDir      = OptionsManager::getKeysDir();
		$allowFopen   = (bool) ini_get( 'allow_url_fopen' );
		$openSsl      = extension_loaded( 'openssl' );
		$writableRoot = is_dir( $wellKnown ) ? is_writable( $wellKnown ) : is_writable( ABSPATH );
		$writableKeys = is_dir( $keysDir ) ? is_writable( $keysDir ) : true;
		$proxy        = $httpsManager->detectProxy();
		$uapi         = $cpanel->isUapiAvailable();

		return array(
			array(
				'key'    => 'php',
				'label'  => 'PHP Version',
				'value'  => PHP_VERSION,
				'status' => version_compare( PHP_VERSION, '7.4.0', '>=' ) ? 'pass' : 'warn',
				'detail' => 'PHP 7.4 or higher recommended (8.x supported).',
			),
			array(
				'key'    => 'openssl',
				'label'  => 'OpenSSL Extension',
				'value'  => $openSsl ? ( OPENSSL_VERSION_TEXT ) : 'Missing',
				'status' => $openSsl ? 'pass' : 'fail',
				'detail' => $openSsl ? 'Required for ACME v2 certificate generation.' : 'Enable PHP OpenSSL to generate Let\'s Encrypt certificates.',
			),
			array(
				'key'    => 'fopen',
				'label'  => 'allow_url_fopen',
				'value'  => $allowFopen ? 'Enabled' : 'Disabled',
				'status' => $allowFopen ? 'pass' : 'warn',
				'detail' => 'Used by some hosting environments for remote checks.',
			),
			array(
				'key'    => 'well_known',
				'label'  => '.well-known Writability',
				'value'  => $writableRoot ? 'Writable' : 'Read-only',
				'status' => $writableRoot ? 'pass' : 'warn',
				'detail' => $writableRoot ? 'Automatic HTTP-01 verification can place files.' : 'Use manual upload or DNS-01 verification.',
			),
			array(
				'key'    => 'keys_dir',
				'label'  => 'Protected Keys Directory',
				'value'  => $writableKeys ? 'Protected & Writable' : 'Check Permissions',
				'status' => $writableKeys ? 'pass' : 'warn',
				'detail' => 'Stored outside plugin folder with deny rules (.htaccess + index.php).',
			),
			array(
				'key'    => 'cpanel',
				'label'  => 'cPanel CLI (uapi)',
				'value'  => $uapi ? 'Available' : 'Not Detected',
				'status' => $uapi ? 'pass' : 'info',
				'detail' => $uapi ? 'One-click certificate install and auto-renewal supported.' : 'Download certificate files to install via your host panel.',
			),
			array(
				'key'    => 'proxy',
				'label'  => 'Server / Proxy Layer',
				'value'  => $proxy,
				'status' => 'info',
				'detail' => 'SSLKit automatically honors Cloudflare and reverse-proxy HTTPS headers.',
			),
			array(
				'key'    => 'htaccess',
				'label'  => '.htaccess Writability',
				'value'  => HtaccessManager::isWritable() ? 'Writable' : 'Read-only',
				'status' => HtaccessManager::isWritable() ? 'pass' : 'info',
				'detail' => HtaccessManager::isWritable()
					? 'Apache managed redirect and header rules can be written automatically.'
					: 'Use the copyable Apache or Nginx snippet manually.',
			),
			array(
				'key'    => 'site_urls',
				'label'  => 'WP_HOME / WP_SITEURL',
				'value'  => ( defined( 'WP_HOME' ) || defined( 'WP_SITEURL' ) ) ? 'Locked in wp-config.php' : 'Editable in DB',
				'status' => 'info',
				'detail' => ( defined( 'WP_HOME' ) || defined( 'WP_SITEURL' ) )
					? 'Site URL constants are locked in wp-config.php — update them there if switching scheme.'
					: '1-click HTTPS migration and rollback can update home & siteurl safely.',
			),
		);
	}

	/**
	 * Build structured data for printable Client SSL Health Report (Pro).
	 *
	 * @return array<string, mixed>
	 */
	public static function buildClientReport(): array {
		$auditor = new SslAuditor();
		$audit   = $auditor->runAudit( true );

		return array(
			'generatedAt'   => gmdate( 'Y-m-d H:i \U\T\C' ),
			'siteName'      => (string) get_bloginfo( 'name' ),
			'siteUrl'       => (string) home_url(),
			'domain'        => $audit['domain'],
			'overallStatus' => $audit['overallStatus'],
			'proxy'         => $audit['proxy'],
			'layers'        => $audit['layers'],
		);
	}
}
