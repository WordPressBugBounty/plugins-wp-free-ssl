<?php
/**
 * Managed Apache .htaccess writer and copyable Nginx configuration generator.
 *
 * Writes only inside `# BEGIN SSLKit` ... `# END SSLKit` markers, keeping a
 * one-time backup and preserving all other server rules.
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class HtaccessManager {

	public const MARKER_START = '# BEGIN SSLKit';

	public const MARKER_END = '# END SSLKit';

	/**
	 * Default WordPress root .htaccess path.
	 *
	 * @return string
	 */
	public static function getDefaultPath(): string {
		return rtrim( ABSPATH, '/\\' ) . DIRECTORY_SEPARATOR . '.htaccess';
	}

	/**
	 * Check whether .htaccess (or its parent directory) is writable.
	 *
	 * @param string|null $path Optional file path override.
	 * @return bool
	 */
	public static function isWritable( ?string $path = null ): bool {
		$target = $path ?? self::getDefaultPath();
		if ( file_exists( $target ) ) {
			return is_writable( $target );
		}
		return is_writable( dirname( $target ) );
	}

	/**
	 * Build managed Apache .htaccess rules block (empty string if nothing to emit).
	 *
	 * @param array<string, mixed> $settings Plugin settings.
	 * @param bool                 $isPro    Whether Pro license is active.
	 * @return string
	 */
	public static function buildRules( array $settings, bool $isPro ): string {
		$lines = array();

		if ( ! empty( $settings['force_https'] ) && ( $settings['redirect_method'] ?? 'php' ) === 'htaccess' ) {
			$lines[] = '<IfModule mod_rewrite.c>';
			$lines[] = 'RewriteEngine On';
			$lines[] = 'RewriteCond %{HTTPS} !=on';
			$lines[] = 'RewriteCond %{HTTP:X-Forwarded-Proto} !https [NC]';
			$lines[] = 'RewriteCond %{HTTP:CF-Visitor} !"scheme":"https" [NC]';
			$lines[] = 'RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]';
			$lines[] = '</IfModule>';
		}

		$headers = SecurityHeaders::buildHeaders( $settings, true, $isPro );
		if ( ! empty( $headers ) ) {
			$lines[] = '<IfModule mod_headers.c>';
			foreach ( $headers as $name => $value ) {
				$safeName  = preg_replace( '/[^A-Za-z0-9-]/', '', $name ) ?? '';
				$safeValue = str_replace( array( "\\", '"', "\r", "\n" ), array( "\\\\", '\\"', '', '' ), $value );
				if ( $safeName !== '' ) {
					$lines[] = sprintf( 'Header always set %s "%s"', $safeName, $safeValue );
				}
			}
			$lines[] = '</IfModule>';
		}

		if ( empty( $lines ) ) {
			return '';
		}

		return self::MARKER_START . "\n" . implode( "\n", $lines ) . "\n" . self::MARKER_END;
	}

	/**
	 * Build copyable Nginx server-block snippet for HTTPS redirect and security headers.
	 *
	 * @param array<string, mixed> $settings Plugin settings.
	 * @param bool                 $isPro    Whether Pro license is active.
	 * @return string
	 */
	public static function buildNginxSnippet( array $settings, bool $isPro ): string {
		$lines = array( '# SSLKit Nginx snippet (place inside your server { } block)' );

		if ( ! empty( $settings['force_https'] ) ) {
			$lines[] = '# Force HTTPS redirect (port 80 server block):';
			$lines[] = 'return 301 https://$host$request_uri;';
		}

		$headers = SecurityHeaders::buildHeaders( $settings, true, $isPro );
		if ( ! empty( $headers ) ) {
			$lines[] = '';
			$lines[] = '# Security headers (port 443 server block):';
			foreach ( $headers as $name => $value ) {
				$safeName  = preg_replace( '/[^A-Za-z0-9-]/', '', $name ) ?? '';
				$safeValue = str_replace( array( "\\", '"', "\r", "\n" ), array( "\\\\", '\\"', '', '' ), $value );
				if ( $safeName !== '' ) {
					$lines[] = sprintf( 'add_header %s "%s" always;', $safeName, $safeValue );
				}
			}
		}

		if ( empty( $settings['force_https'] ) && empty( $headers ) ) {
			$lines[] = '# Enable Force HTTPS or security headers to generate Nginx rules.';
		}

		return implode( "\n", $lines );
	}

	/**
	 * Synchronize the managed SSLKit block in .htaccess.
	 *
	 * @param array<string, mixed> $settings Plugin settings.
	 * @param bool                 $isPro    Whether Pro license is active.
	 * @param string|null          $path     Optional file path override.
	 * @return array{written: bool, message: string}
	 */
	public static function sync( array $settings, bool $isPro, ?string $path = null ): array {
		$target = $path ?? self::getDefaultPath();

		if ( empty( $settings['write_htaccess_rules'] ) ) {
			self::removeRules( $target );
			return array(
				'written' => false,
				'message' => 'Managed .htaccess rules disabled.',
			);
		}

		if ( ! self::isWritable( $target ) ) {
			return array(
				'written' => false,
				'message' => '.htaccess is not writable. Copy the snippet manually or adjust file permissions.',
			);
		}

		$existing = file_exists( $target ) ? (string) file_get_contents( $target ) : '';

		// One-time backup before SSLKit ever modifies an existing .htaccess file.
		if ( file_exists( $target ) ) {
			$backup = $target . '.sslkit.bak';
			if ( ! file_exists( $backup ) ) {
				@copy( $target, $backup );
			}
		}

		$cleaned = self::stripBlock( $existing );
		$rules   = self::buildRules( $settings, $isPro );

		if ( $rules === '' ) {
			$updated = $cleaned;
		} else {
			$updated = self::prependBlock( $cleaned, $rules );
		}

		$bytes = @file_put_contents( $target, $updated, LOCK_EX );
		if ( $bytes === false ) {
			return array(
				'written' => false,
				'message' => 'Failed to write .htaccess file.',
			);
		}

		return array(
			'written' => true,
			'message' => $rules === ''
				? 'Removed empty SSLKit block from .htaccess.'
				: 'Managed SSLKit rules written to .htaccess.',
		);
	}

	/**
	 * Safely strip only the `# BEGIN SSLKit` ... `# END SSLKit` block from .htaccess.
	 *
	 * @param string|null $path Optional file path override.
	 * @return bool True when file was clean or block removed successfully.
	 */
	public static function removeRules( ?string $path = null ): bool {
		$target = $path ?? self::getDefaultPath();
		if ( ! file_exists( $target ) ) {
			return true;
		}
		if ( ! is_writable( $target ) ) {
			return false;
		}

		$existing = (string) file_get_contents( $target );
		$cleaned  = self::stripBlock( $existing );
		if ( $cleaned === $existing ) {
			return true;
		}

		return @file_put_contents( $target, $cleaned, LOCK_EX ) !== false;
	}

	/**
	 * Remove any existing SSLKit marker block while preserving surrounding content.
	 *
	 * @param string $content File content.
	 * @return string
	 */
	private static function stripBlock( string $content ): string {
		$pattern = '/^' . preg_quote( self::MARKER_START, '/' ) . '.*?^' . preg_quote( self::MARKER_END, '/' ) . '\r?\n*/ms';
		$cleaned = preg_replace( $pattern, '', $content );
		return is_string( $cleaned ) ? $cleaned : $content;
	}

	/**
	 * Insert SSLKit block before `# BEGIN WordPress` (or at the top of the file).
	 *
	 * @param string $content Existing content without SSLKit block.
	 * @param string $block   New SSLKit block.
	 * @return string
	 */
	private static function prependBlock( string $content, string $block ): string {
		$trimmed = ltrim( $content, "\r\n" );
		if ( $trimmed === '' ) {
			return $block . "\n";
		}

		$wpPos = stripos( $trimmed, '# BEGIN WordPress' );
		if ( $wpPos !== false ) {
			$before = rtrim( substr( $trimmed, 0, $wpPos ) );
			$after  = ltrim( substr( $trimmed, $wpPos ) );
			return ( $before !== '' ? $before . "\n\n" : '' ) . $block . "\n\n" . $after;
		}

		return $block . "\n\n" . $trimmed;
	}
}
