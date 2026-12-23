<?php
/**
 * Safe cPanel UAPI SSL installer with strict escaping.
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class CpanelInstaller {

	/**
	 * Check whether cPanel CLI `uapi` is available on this host.
	 *
	 * @return bool
	 */
	public function isUapiAvailable(): bool {
		if ( ! function_exists( 'shell_exec' ) ) {
			return false;
		}

		$disabled = array_map( 'trim', explode( ',', (string) ini_get( 'disable_functions' ) ) );
		if ( in_array( 'shell_exec', $disabled, true ) ) {
			return false;
		}

		$path = @shell_exec( 'which uapi 2>/dev/null' );
		return is_string( $path ) && trim( $path ) !== '';
	}

	/**
	 * Install SSL certificate via cPanel UAPI CLI with strict domain validation and shell escaping.
	 *
	 * @param string $domain   Target domain.
	 * @param string $cert     PEM certificate.
	 * @param string $key      PEM private key.
	 * @param string $caBundle PEM CA bundle / chain.
	 * @return array{success: bool, message: string, output?: string}
	 */
	public function installViaUapi( string $domain, string $cert, string $key, string $caBundle ): array {
		$domain = strtolower( trim( $domain ) );
		if ( ! OptionsManager::isValidDomain( $domain ) ) {
			return array(
				'success' => false,
				'message' => 'Invalid domain name for cPanel installation.',
			);
		}

		if ( ! $this->isUapiAvailable() ) {
			return array(
				'success' => false,
				'message' => 'cPanel UAPI command-line tool is not available on this server.',
			);
		}

		if ( trim( $cert ) === '' || trim( $key ) === '' ) {
			return array(
				'success' => false,
				'message' => 'Certificate and private key are required.',
			);
		}

		$certArg = urlencode( str_replace( "\r\n", "\n", $cert ) );
		$keyArg  = urlencode( str_replace( "\r\n", "\n", $key ) );
		$caArg   = urlencode( str_replace( "\r\n", "\n", $caBundle ) );

		$command = sprintf(
			'uapi SSL install_ssl domain=%s cert=%s key=%s cabundle=%s --output=json 2>&1',
			escapeshellarg( $domain ),
			escapeshellarg( $certArg ),
			escapeshellarg( $keyArg ),
			escapeshellarg( $caArg )
		);

		$output = @shell_exec( $command );
		if ( ! is_string( $output ) || trim( $output ) === '' ) {
			return array(
				'success' => false,
				'message' => 'cPanel UAPI returned an empty response.',
			);
		}

		$decoded = json_decode( $output, true );
		if ( is_array( $decoded ) && isset( $decoded['result']['status'] ) ) {
			if ( (int) $decoded['result']['status'] === 1 ) {
				return array(
					'success' => true,
					'message' => 'SSL certificate installed on cPanel successfully.',
					'output'  => $output,
				);
			}
			$errors = isset( $decoded['result']['errors'] ) && is_array( $decoded['result']['errors'] )
				? implode( ' ', $decoded['result']['errors'] )
				: 'Unknown cPanel error.';
			return array(
				'success' => false,
				'message' => $errors,
				'output'  => $output,
			);
		}

		return array(
			'success' => false,
			'message' => 'Could not parse cPanel UAPI response.',
			'output'  => $output,
		);
	}

	/**
	 * Install SSL certificate via cPanel HTTP UAPI using a one-shot API token (never stored).
	 * Works on shared hosts where shell_exec() / CLI uapi is disabled.
	 *
	 * @param string $host     cPanel hostname (e.g., server.example.com or example.com).
	 * @param string $username cPanel username.
	 * @param string $apiToken cPanel API token.
	 * @param string $domain   Target domain.
	 * @param string $cert     PEM certificate.
	 * @param string $key      PEM private key.
	 * @param string $caBundle PEM CA bundle / chain.
	 * @return array{success: bool, message: string}
	 */
	public function installViaApiToken(
		string $host,
		string $username,
		string $apiToken,
		string $domain,
		string $cert,
		string $key,
		string $caBundle
	): array {
		$host     = strtolower( trim( $host ) );
		$host     = (string) preg_replace( '#^https?://#i', '', $host );
		$host     = (string) preg_replace( '#[:/].*$#', '', $host );
		$username = trim( $username );
		$apiToken = trim( $apiToken );
		$domain   = strtolower( trim( $domain ) );

		if ( ! OptionsManager::isValidDomain( $host ) ) {
			return array(
				'success' => false,
				'message' => 'Invalid cPanel hostname.',
			);
		}
		if ( ! OptionsManager::isValidDomain( $domain ) ) {
			return array(
				'success' => false,
				'message' => 'Invalid target domain.',
			);
		}
		if ( $username === '' || $apiToken === '' ) {
			return array(
				'success' => false,
				'message' => 'cPanel username and API token are required.',
			);
		}
		if ( trim( $cert ) === '' || trim( $key ) === '' ) {
			return array(
				'success' => false,
				'message' => 'Certificate and private key are required.',
			);
		}

		$endpoint = sprintf( 'https://%s:2083/execute/SSL/install_ssl', $host );
		$response = wp_remote_post(
			$endpoint,
			array(
				'timeout' => 25,
				'headers' => array(
					'Authorization' => sprintf( 'cpanel %s:%s', $username, $apiToken ),
				),
				'body'    => array(
					'domain'   => $domain,
					'cert'     => str_replace( "\r\n", "\n", $cert ),
					'key'      => str_replace( "\r\n", "\n", $key ),
					'cabundle' => str_replace( "\r\n", "\n", $caBundle ),
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			return array(
				'success' => false,
				'message' => 'Could not connect to cPanel API: ' . $response->get_error_message(),
			);
		}

		$decoded = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( is_array( $decoded ) && isset( $decoded['status'] ) ) {
			if ( (int) $decoded['status'] === 1 ) {
				return array(
					'success' => true,
					'message' => 'SSL certificate installed via cPanel API successfully.',
				);
			}
			$errors = isset( $decoded['errors'] ) && is_array( $decoded['errors'] )
				? implode( ' ', $decoded['errors'] )
				: 'cPanel API returned an error.';
			return array(
				'success' => false,
				'message' => $errors,
			);
		}

		return array(
			'success' => false,
			'message' => 'Unexpected response from cPanel API (check host, username, and token).',
		);
	}
}
