<?php
/**
 * Enqueues Vite-built Vue 3 admin SPA assets.
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class LoadAssets {

	/**
	 * Enqueue admin SPA script and stylesheet with filemtime cache-busting.
	 *
	 * @return void
	 */
	public function enqueueAssets(): void {
		$jsPath  = SSLKIT_DIR . 'assets/js/start.js';
		$cssPath = SSLKIT_DIR . 'assets/css/start.css';
		$jsVer   = file_exists( $jsPath ) ? (string) filemtime( $jsPath ) : SSLKIT_VERSION;
		$cssVer  = file_exists( $cssPath ) ? (string) filemtime( $cssPath ) : SSLKIT_VERSION;

		wp_enqueue_script( 'sslkit-script-boot', SSLKIT_URL . 'assets/js/start.js', array(), $jsVer, true );
		add_filter(
			'script_loader_tag',
			static function ( string $tag, string $handle ): string {
				if ( $handle === 'sslkit-script-boot' ) {
					return str_replace( '<script ', '<script type="module" ', $tag );
				}
				return $tag;
			},
			10,
			2
		);

		wp_enqueue_style( 'sslkit-global-styling', SSLKIT_URL . 'assets/css/start.css', array(), $cssVer );
	}
}
