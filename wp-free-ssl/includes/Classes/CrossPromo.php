<?php
/**
 * CrossPromo
 *
 * WordPress.org-compliant 1-click sibling plugin discovery, installation,
 * activation, and dismissal handler for SSLKit.
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CrossPromo {

	public const NONCE_ACTION = AjaxController::NONCE_ACTION;
	public const DISMISS_KEY  = 'sslkit_cross_promo_dismissed';

	/**
	 * Strict allowlist catalog of sibling plugins promoted inside SSLKit.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public static function getCatalog(): array {
		return array(
			'imagepilot' => array(
				'slug'        => 'imagepilot',
				'name'        => 'Image Pilot',
				'tagline'     => 'Safe Media Cleaner & Local Image Optimizer',
				'description' => 'Reclaim gigabytes of wasted disk space safely with Quarantine, 1-click rollback, duplicate detection, and local GD/Imagick optimization.',
				'highlights'  => array( '4-Layer Storage Audit', 'Protected Quarantine', '1-Click Rollback' ),
				'icon'        => 'imagepilot',
				'icon_url'    => SSLKIT_URL . 'assets/img/promo-imagepilot.png',
				'plugin_file' => 'imagepilot/imagepilot.php',
				'alt_files'   => array( 'imagepilot-pro/imagepilot.php' ),
				'admin_url'   => admin_url( 'admin.php?page=imagepilot' ),
				'wp_org_url'  => 'https://wordpress.org/plugins/imagepilot/',
			),
		);
	}

	/**
	 * Resolve installation and activation status for every allowlisted sibling plugin.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public static function getPluginsStatus(): array {
		if ( ! function_exists( 'is_plugin_active' ) && defined( 'ABSPATH' ) ) {
			$pluginPhp = ABSPATH . 'wp-admin/includes/plugin.php';
			if ( file_exists( $pluginPhp ) ) {
				require_once $pluginPhp;
			}
		}

		$canInstall  = current_user_can( 'install_plugins' );
		$canActivate = current_user_can( 'activate_plugins' );
		$result      = array();

		foreach ( self::getCatalog() as $item ) {
			$candidates    = array_merge( array( $item['plugin_file'] ), $item['alt_files'] );
			$status        = 'not_installed';
			$installedFile = '';

			foreach ( $candidates as $file ) {
				if ( function_exists( 'is_plugin_active' ) && is_plugin_active( $file ) ) {
					$status        = 'active';
					$installedFile = $file;
					break;
				}
			}

			if ( 'active' !== $status ) {
				foreach ( $candidates as $file ) {
					if ( defined( 'WP_PLUGIN_DIR' ) && file_exists( WP_PLUGIN_DIR . '/' . $file ) ) {
						$status        = 'installed';
						$installedFile = $file;
						break;
					}
				}
			}

			$result[] = array(
				'slug'           => $item['slug'],
				'name'           => $item['name'],
				'tagline'        => $item['tagline'],
				'description'    => $item['description'],
				'highlights'     => $item['highlights'],
				'icon'           => $item['icon'],
				'icon_url'       => $item['icon_url'],
				'admin_url'      => $item['admin_url'],
				'wp_org_url'     => $item['wp_org_url'],
				'status'         => $status,
				'installed_file' => $installedFile,
				'can_install'    => $canInstall,
				'can_activate'   => $canActivate,
			);
		}

		return $result;
	}

	/**
	 * Build localized client bootstrap config.
	 *
	 * @return array<string, mixed>
	 */
	public static function getClientConfig(): array {
		$userId    = function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0;
		$dismissed = $userId > 0 ? (bool) get_user_meta( $userId, self::DISMISS_KEY, true ) : false;

		return array(
			'plugins'   => self::getPluginsStatus(),
			'dismissed' => $dismissed,
		);
	}

	/**
	 * Read and sanitize the requested slug from POST or JSON payload.
	 *
	 * @return string
	 */
	private static function readSlug(): string {
		if ( isset( $_POST['slug'] ) && is_string( $_POST['slug'] ) ) {
			return sanitize_key( wp_unslash( $_POST['slug'] ) );
		}
		if ( isset( $_POST['payload'] ) && is_string( $_POST['payload'] ) ) {
			$decoded = json_decode( wp_unslash( $_POST['payload'] ), true );
			if ( is_array( $decoded ) && isset( $decoded['slug'] ) && is_string( $decoded['slug'] ) ) {
				return sanitize_key( $decoded['slug'] );
			}
		}
		return '';
	}

	/**
	 * Find a single plugin status entry by slug.
	 *
	 * @param string $slug Plugin slug.
	 * @return array<string, mixed>|null
	 */
	private static function findStatus( string $slug ): ?array {
		foreach ( self::getPluginsStatus() as $entry ) {
			if ( $entry['slug'] === $slug ) {
				return $entry;
			}
		}
		return null;
	}

	/**
	 * AJAX: Install and activate an allowlisted sibling plugin.
	 *
	 * @return void
	 */
	public static function ajaxInstallSibling(): void {
		check_ajax_referer( self::NONCE_ACTION, 'nonce' );
		if ( ! current_user_can( 'manage_options' ) || ! current_user_can( 'install_plugins' ) ) {
			wp_send_json_error( array( 'message' => 'You do not have permission to install plugins.' ), 403 );
		}

		$slug    = self::readSlug();
		$catalog = self::getCatalog();
		if ( '' === $slug || ! isset( $catalog[ $slug ] ) ) {
			wp_send_json_error( array( 'message' => 'Unknown plugin.' ), 400 );
		}

		$item    = $catalog[ $slug ];
		$current = self::findStatus( $slug );

		if ( $current && 'active' === $current['status'] ) {
			wp_send_json_success(
				array(
					'plugins' => self::getPluginsStatus(),
					'message' => sprintf( '%s is already active.', $item['name'] ),
				)
			);
		}

		if ( $current && 'installed' === $current['status'] ) {
			if ( current_user_can( 'activate_plugins' ) && ! empty( $current['installed_file'] ) ) {
				if ( ! function_exists( 'activate_plugin' ) ) {
					require_once ABSPATH . 'wp-admin/includes/plugin.php';
				}
				$activated = activate_plugin( $current['installed_file'] );
				if ( is_wp_error( $activated ) ) {
					wp_send_json_error( array( 'message' => $activated->get_error_message() ), 500 );
				}
			}
			wp_send_json_success(
				array(
					'plugins' => self::getPluginsStatus(),
					'message' => sprintf( '%s activated successfully.', $item['name'] ),
				)
			);
		}

		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/misc.php';
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		require_once ABSPATH . 'wp-admin/includes/plugin-install.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';

		$api = plugins_api(
			'plugin_information',
			array(
				'slug'   => $slug,
				'fields' => array(
					'sections' => false,
				),
			)
		);

		if ( is_wp_error( $api ) ) {
			wp_send_json_error( array( 'message' => $api->get_error_message() ), 500 );
		}

		if ( empty( $api->download_link ) ) {
			wp_send_json_error( array( 'message' => 'Could not retrieve the plugin download package.' ), 500 );
		}

		$skin     = new \WP_Ajax_Upgrader_Skin();
		$upgrader = new \Plugin_Upgrader( $skin );
		$result   = $upgrader->install( $api->download_link );

		if ( is_wp_error( $result ) ) {
			wp_send_json_error( array( 'message' => $result->get_error_message() ), 500 );
		}

		if ( ! $result ) {
			$skinErrors = $skin->get_errors();
			$errorMsg   = ( $skinErrors && $skinErrors->has_errors() )
				? $skinErrors->get_error_message()
				: 'Plugin installation failed. Check filesystem permissions or install from WordPress.org.';
			wp_send_json_error( array( 'message' => $errorMsg ), 500 );
		}

		$refreshed = self::findStatus( $slug );
		$message   = sprintf( '%s installed successfully.', $item['name'] );

		if ( $refreshed && ! empty( $refreshed['installed_file'] ) && 'active' !== $refreshed['status'] && current_user_can( 'activate_plugins' ) ) {
			$activated = activate_plugin( $refreshed['installed_file'] );
			if ( is_wp_error( $activated ) ) {
				wp_send_json_success(
					array(
						'plugins' => self::getPluginsStatus(),
						'message' => sprintf( '%s installed, but could not auto-activate: %s', $item['name'], $activated->get_error_message() ),
					)
				);
			}
			$message = sprintf( '%s installed and activated.', $item['name'] );
		}

		wp_send_json_success(
			array(
				'plugins' => self::getPluginsStatus(),
				'message' => $message,
			)
		);
	}

	/**
	 * AJAX: Activate an already-installed allowlisted sibling plugin.
	 *
	 * @return void
	 */
	public static function ajaxActivateSibling(): void {
		check_ajax_referer( self::NONCE_ACTION, 'nonce' );
		if ( ! current_user_can( 'manage_options' ) || ! current_user_can( 'activate_plugins' ) ) {
			wp_send_json_error( array( 'message' => 'You do not have permission to activate plugins.' ), 403 );
		}

		$slug    = self::readSlug();
		$catalog = self::getCatalog();
		if ( '' === $slug || ! isset( $catalog[ $slug ] ) ) {
			wp_send_json_error( array( 'message' => 'Unknown plugin.' ), 400 );
		}

		$item    = $catalog[ $slug ];
		$current = self::findStatus( $slug );

		if ( ! $current || empty( $current['installed_file'] ) ) {
			wp_send_json_error( array( 'message' => sprintf( '%s is not installed.', $item['name'] ) ), 404 );
		}

		if ( 'active' !== $current['status'] ) {
			if ( ! function_exists( 'activate_plugin' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			$activated = activate_plugin( $current['installed_file'] );
			if ( is_wp_error( $activated ) ) {
				wp_send_json_error( array( 'message' => $activated->get_error_message() ), 500 );
			}
		}

		wp_send_json_success(
			array(
				'plugins' => self::getPluginsStatus(),
				'message' => sprintf( '%s activated successfully.', $item['name'] ),
			)
		);
	}

	/**
	 * AJAX: Dismiss the overview cross-promo banner for the current user.
	 *
	 * @return void
	 */
	public static function ajaxDismissPromo(): void {
		check_ajax_referer( self::NONCE_ACTION, 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => 'Unauthorized.' ), 403 );
		}

		update_user_meta( get_current_user_id(), self::DISMISS_KEY, '1' );
		wp_send_json_success( array( 'dismissed' => true ) );
	}
}
