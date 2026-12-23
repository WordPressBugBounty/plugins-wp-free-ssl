<?php
/**
 * PSR-4 Autoloader for SSLKit.
 *
 * @package SSLKit
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'sslkit_autoload' ) ) {
	/**
	 * Load SSLKit classes from includes/.
	 *
	 * @param string $class Fully-qualified class name.
	 * @return void
	 */
	function sslkit_autoload( string $class ): void {
		$prefix = 'SSLKit\\';
		if ( strpos( $class, $prefix ) !== 0 ) {
			return;
		}

		$relative = substr( $class, strlen( $prefix ) );
		$path     = __DIR__ . DIRECTORY_SEPARATOR . str_replace( '\\', DIRECTORY_SEPARATOR, $relative ) . '.php';

		if ( is_file( $path ) ) {
			require_once $path;
		}
	}

	spl_autoload_register( 'sslkit_autoload' );
}
