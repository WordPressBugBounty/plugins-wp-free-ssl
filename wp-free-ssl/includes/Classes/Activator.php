<?php
/**
 * Activation, v1.2.8 migration, protected keys dir setup, and cron scheduling.
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Activator {

	public const DB_VERSION = '2.0.0';

	/**
	 * Run on plugin activation.
	 *
	 * @return void
	 */
	public static function activate(): void {
		self::migrateLegacyOptions();
		self::ensureProtectedKeysDir();
		self::scheduleCron();
		update_option( OptionsManager::DB_VERSION_OPTION, self::DB_VERSION );
	}

	/**
	 * Run migration check on every boot so upgrades from v1.2.8 migrate cleanly.
	 *
	 * @return void
	 */
	public static function checkMigration(): void {
		$installed = (string) get_option( OptionsManager::DB_VERSION_OPTION, '' );
		if ( $installed === self::DB_VERSION ) {
			return;
		}
		self::activate();
	}

	/**
	 * Run on plugin deactivation.
	 *
	 * @return void
	 */
	public static function deactivate(): void {
		if ( function_exists( 'wp_clear_scheduled_hook' ) ) {
			wp_clear_scheduled_hook( ExpiryMonitor::CRON_HOOK );
		}
		HtaccessManager::removeRules();
	}

	/**
	 * Migrate legacy v1.2.8 option keys (including typo'd wppssl_ssl_activated).
	 *
	 * @return void
	 */
	public static function migrateLegacyOptions(): void {
		$existing = get_option( OptionsManager::OPTION_KEY, null );
		if ( is_array( $existing ) ) {
			return;
		}

		$defaults = OptionsManager::defaults();

		// Legacy v1.2.8 had a double-'p' typo: wppssl_ssl_activated.
		if ( (string) get_option( 'wppssl_ssl_activated', '0' ) === '1' ) {
			$defaults['force_https']         = true;
			$defaults['mixed_content_fixer'] = true;
		}

		$legacyDomain = trim( (string) get_option( 'wpssl_basedomain', '' ) );
		if ( $legacyDomain !== '' ) {
			$legacyDomain = (string) preg_replace( '/^www\./i', '', strtolower( $legacyDomain ) );
			if ( OptionsManager::isValidDomain( $legacyDomain ) ) {
				$defaults['acme_domain'] = $legacyDomain;
			}
		}

		$legacyEmail = trim( (string) get_option( 'wpssl_email', '' ) );
		if ( $legacyEmail !== '' ) {
			$defaults['acme_email']         = sanitize_email( $legacyEmail );
			$defaults['expiry_alert_email'] = sanitize_email( $legacyEmail );
		}

		$defaults['health_endpoint_token'] = OptionsManager::generateToken();

		update_option( OptionsManager::OPTION_KEY, OptionsManager::sanitize( $defaults ) );
	}

	/**
	 * Create protected ACME keys directory inside uploads with deny rules.
	 *
	 * @return string Directory path.
	 */
	public static function ensureProtectedKeysDir(): string {
		$dir = OptionsManager::getKeysDir();

		if ( ! is_dir( $dir ) ) {
			if ( function_exists( 'wp_mkdir_p' ) ) {
				wp_mkdir_p( $dir );
			} else {
				@mkdir( $dir, 0700, true );
			}
		}

		@chmod( $dir, 0700 );

		$htaccess = $dir . DIRECTORY_SEPARATOR . '.htaccess';
		if ( ! is_file( $htaccess ) ) {
			$rules  = "# SSLKit - Deny all direct access to private keys\n";
			$rules .= "<IfModule mod_authz_core.c>\n";
			$rules .= "    Require all denied\n";
			$rules .= "</IfModule>\n";
			$rules .= "<IfModule !mod_authz_core.c>\n";
			$rules .= "    Order allow,deny\n";
			$rules .= "    Deny from all\n";
			$rules .= "</IfModule>\n";
			@file_put_contents( $htaccess, $rules );
		}

		$indexFile = $dir . DIRECTORY_SEPARATOR . 'index.php';
		if ( ! is_file( $indexFile ) ) {
			@file_put_contents( $indexFile, "<?php\n// Silence is golden.\n" );
		}

		$nginxStub = $dir . DIRECTORY_SEPARATOR . 'README.txt';
		if ( ! is_file( $nginxStub ) ) {
			@file_put_contents(
				$nginxStub,
				"SSLKit protected key directory.\nIf running Nginx, ensure this directory is blocked via `deny all;`.\n"
			);
		}

		return $dir;
	}

	/**
	 * Ensure daily SSL expiry monitoring cron is scheduled.
	 *
	 * @return void
	 */
	public static function scheduleCron(): void {
		if ( function_exists( 'wp_next_scheduled' ) && function_exists( 'wp_schedule_event' ) ) {
			if ( ! wp_next_scheduled( ExpiryMonitor::CRON_HOOK ) ) {
				wp_schedule_event( time() + 3600, 'daily', ExpiryMonitor::CRON_HOOK );
			}
		}
	}
}
