<?php
/**
 * Zero-dependency ACME v2 (RFC 8555) client using wp_remote_request() and PHP OpenSSL.
 *
 * Replaces outdated lib/vendor/ (LEClient, Guzzle, Symfony, Defuse) completely.
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class AcmeClient {

	public const LETS_ENCRYPT_DIRECTORY = 'https://acme-v02.api.letsencrypt.org/directory';

	public const LETS_ENCRYPT_STAGING_DIRECTORY = 'https://acme-staging-v02.api.letsencrypt.org/directory';

	public const STATE_OPTION = 'sslkit_acme_state';

	/** @var string */
	private string $directoryUrl;

	/** @var array<string, string>|null */
	private ?array $directory = null;

	/** @var string */
	private string $keysDir;

	/** @var string */
	private string $lastNonce = '';

	/** @var bool */
	private bool $staging;

	/** @var string */
	private string $accountKeyFile;

	/** @var string */
	private string $accountUrlOption;

	/**
	 * @param string|null $directoryUrl Optional ACME directory override.
	 * @param string|null $keysDir      Optional keys directory override.
	 * @param bool        $staging      Use Let's Encrypt staging directory for safe testing.
	 */
	public function __construct( ?string $directoryUrl = null, ?string $keysDir = null, bool $staging = false ) {
		$this->staging          = $staging;
		$this->directoryUrl     = $directoryUrl ?? ( $staging ? self::LETS_ENCRYPT_STAGING_DIRECTORY : self::LETS_ENCRYPT_DIRECTORY );
		$this->keysDir          = $keysDir ?? OptionsManager::getKeysDir();
		$this->accountKeyFile   = $staging ? 'account_staging_private.pem' : 'account_private.pem';
		$this->accountUrlOption = $staging ? 'sslkit_acme_staging_account_url' : 'sslkit_acme_account_url';
	}

	/**
	 * Whether this client targets the Let's Encrypt staging directory.
	 *
	 * @return bool
	 */
	public function isStaging(): bool {
		return $this->staging;
	}

	/**
	 * RFC 7515 base64url encoding.
	 *
	 * @param string $data Raw bytes.
	 * @return string
	 */
	public static function base64UrlEncode( string $data ): string {
		return rtrim( strtr( base64_encode( $data ), '+/', '-_' ), '=' );
	}

	/**
	 * Build RSA JWK array from an OpenSSL private key resource/object.
	 *
	 * @param \OpenSSLAsymmetricKey|resource $privateKey RSA key.
	 * @return array<string, string>
	 * @throws \RuntimeException When key details cannot be read.
	 */
	public static function getJwk( $privateKey ): array {
		$details = openssl_pkey_get_details( $privateKey );
		if ( ! is_array( $details ) || empty( $details['rsa']['n'] ) || empty( $details['rsa']['e'] ) ) {
			throw new \RuntimeException( 'Unable to extract RSA JWK from private key.' );
		}

		// Canonical lexicographical key order (RFC 7638).
		return array(
			'e'   => self::base64UrlEncode( $details['rsa']['e'] ),
			'kty' => 'RSA',
			'n'   => self::base64UrlEncode( $details['rsa']['n'] ),
		);
	}

	/**
	 * Compute RFC 7638 JWK thumbprint (SHA-256 base64url).
	 *
	 * @param array<string, string> $jwk Canonical RSA JWK.
	 * @return string
	 */
	public static function computeThumbprint( array $jwk ): string {
		ksort( $jwk );
		$json = (string) wp_json_encode( $jwk, JSON_UNESCAPED_SLASHES );
		return self::base64UrlEncode( hash( 'sha256', $json, true ) );
	}

	/**
	 * Compute ACME keyAuthorization string.
	 *
	 * @param string $token      Challenge token.
	 * @param string $thumbprint JWK thumbprint.
	 * @return string
	 */
	public static function buildKeyAuthorization( string $token, string $thumbprint ): string {
		return $token . '.' . $thumbprint;
	}

	/**
	 * Compute DNS-01 TXT record value from keyAuthorization.
	 *
	 * @param string $keyAuthorization Key authorization string.
	 * @return string
	 */
	public static function buildDnsDigest( string $keyAuthorization ): string {
		return self::base64UrlEncode( hash( 'sha256', $keyAuthorization, true ) );
	}

	/**
	 * Place HTTP-01 challenge files using 0755 permissions (never 0777).
	 *
	 * @param array<int, array<string, string>> $challenges Challenge entries with 'token' and 'keyAuth'.
	 * @param string|null                       $webRoot    Optional webroot path override.
	 * @return array{success: bool, dir: string, files: array<int, string>, message: string}
	 */
	public function placeHttpChallengeFiles( array $challenges, ?string $webRoot = null ): array {
		$root = $webRoot ?? ( defined( 'ABSPATH' ) ? ABSPATH : '' );
		$dir  = rtrim( $root, '/\\' ) . DIRECTORY_SEPARATOR . '.well-known' . DIRECTORY_SEPARATOR . 'acme-challenge';

		if ( ! is_dir( $dir ) ) {
			if ( function_exists( 'wp_mkdir_p' ) ) {
				$created = wp_mkdir_p( $dir );
			} else {
				$created = @mkdir( $dir, 0755, true );
			}
			if ( ! $created && ! is_dir( $dir ) ) {
				return array(
					'success' => false,
					'dir'     => $dir,
					'files'   => array(),
					'message' => 'Could not create .well-known/acme-challenge directory. Use manual upload or DNS verification.',
				);
			}
		}

		@chmod( $dir, 0755 );

		$placed = array();
		foreach ( $challenges as $challenge ) {
			$token   = preg_replace( '/[^A-Za-z0-9_-]/', '', (string) ( $challenge['token'] ?? '' ) ) ?? '';
			$content = (string) ( $challenge['keyAuth'] ?? '' );
			if ( $token === '' || $content === '' ) {
				continue;
			}
			$filePath = $dir . DIRECTORY_SEPARATOR . $token;
			if ( @file_put_contents( $filePath, $content ) === false ) {
				return array(
					'success' => false,
					'dir'     => $dir,
					'files'   => $placed,
					'message' => 'Permission denied while writing challenge file.',
				);
			}
			@chmod( $filePath, 0644 );
			$placed[] = $token;
		}

		return array(
			'success' => count( $placed ) > 0,
			'dir'     => $dir,
			'files'   => $placed,
			'message' => count( $placed ) > 0
				? 'HTTP-01 challenge file(s) placed automatically.'
				: 'No HTTP-01 challenge files were written.',
		);
	}

	/**
	 * Check DNS-01 TXT record propagation for a domain.
	 *
	 * @param string $domain   Target domain (without _acme-challenge prefix).
	 * @param string $expected Expected TXT digest.
	 * @return bool
	 */
	public function verifyDnsTxt( string $domain, string $expected ): bool {
		$host    = '_acme-challenge.' . ltrim( strtolower( trim( $domain ) ), '*.' );
		$records = @dns_get_record( $host, DNS_TXT );
		if ( ! is_array( $records ) ) {
			return false;
		}
		foreach ( $records as $record ) {
			if ( isset( $record['txt'] ) && hash_equals( $expected, trim( (string) $record['txt'] ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Check live DNS-01 propagation for a list of order challenges.
	 *
	 * @param array<int, array<string, mixed>> $dnsChallenges Challenges from ACME state.
	 * @return array<int, array<string, mixed>>
	 */
	public function checkDnsChallenges( array $dnsChallenges ): array {
		$results = array();
		foreach ( $dnsChallenges as $ch ) {
			$domain     = (string) ( $ch['domain'] ?? '' );
			$value      = (string) ( $ch['value'] ?? '' );
			$propagated = ( $domain !== '' && $value !== '' ) ? $this->verifyDnsTxt( $domain, $value ) : false;
			$results[]  = array(
				'domain'     => $domain,
				'record'     => (string) ( $ch['record'] ?? ( '_acme-challenge.' . ltrim( $domain, '*.' ) ) ),
				'value'      => $value,
				'propagated' => $propagated,
			);
		}
		return $results;
	}

	/**
	 * Create a temporary zip archive containing all local certificate files (if ZipArchive is available).
	 *
	 * @return string Temporary zip file path, or empty string if unavailable.
	 */
	public function createZipBundle(): string {
		if ( ! class_exists( '\ZipArchive' ) ) {
			return '';
		}
		$cert = $this->readCertificateFile( 'cert' );
		$key  = $this->readCertificateFile( 'key' );
		if ( $cert === '' || $key === '' ) {
			return '';
		}
		$tmp = tempnam( sys_get_temp_dir(), 'sslkit_bundle_' );
		if ( $tmp === false ) {
			return '';
		}
		$zipPath = $tmp . '.zip';
		@unlink( $tmp );

		$zip = new \ZipArchive();
		if ( $zip->open( $zipPath, \ZipArchive::CREATE | \ZipArchive::OVERWRITE ) !== true ) {
			return '';
		}
		$zip->addFromString( 'certificate.crt', $cert );
		$zip->addFromString( 'private.pem', $key );
		$ca = $this->readCertificateFile( 'ca' );
		if ( $ca !== '' ) {
			$zip->addFromString( 'cabundle.crt', $ca );
		}
		$fullchain = $this->readCertificateFile( 'fullchain' );
		if ( $fullchain !== '' ) {
			$zip->addFromString( 'fullchain.pem', $fullchain );
		}
		$zip->addFromString(
			'README.txt',
			"SSLKit Certificate Bundle\n\n- certificate.crt: Domain certificate\n- private.pem: Private key (keep secret!)\n- cabundle.crt: Intermediate CA chain\n- fullchain.pem: Combined certificate + CA chain (for Nginx)\n"
		);
		$zip->close();
		return $zipPath;
	}

	/**
	 * Start a new ACME order for the given domains and email.
	 *
	 * @param string             $email   Contact email for Let's Encrypt.
	 * @param array<int, string> $domains Domains list (e.g., ['example.com', 'www.example.com']).
	 * @return array<string, mixed>
	 * @throws \RuntimeException On ACME or OpenSSL errors.
	 */
	public function startOrder( string $email, array $domains ): array {
		if ( ! extension_loaded( 'openssl' ) ) {
			throw new \RuntimeException( 'PHP OpenSSL extension is required.' );
		}

		$cleanDomains = array();
		foreach ( $domains as $d ) {
			$d = strtolower( trim( $d ) );
			if ( strpos( $d, '*.' ) === 0 ) {
				if ( OptionsManager::isValidDomain( substr( $d, 2 ) ) ) {
					$cleanDomains[] = $d;
				}
			} elseif ( OptionsManager::isValidDomain( $d ) ) {
				$cleanDomains[] = $d;
			}
		}
		$cleanDomains = array_values( array_unique( $cleanDomains ) );

		if ( empty( $cleanDomains ) ) {
			throw new \RuntimeException( 'Please provide at least one valid domain name.' );
		}

		Activator::ensureProtectedKeysDir();
		$accountKey = $this->loadOrCreateKey( $this->accountKeyFile, 2048 );
		$accountUrl = $this->createOrLoadAccount( $accountKey, $email );

		$identifiers = array_map(
			static function ( string $domain ): array {
				return array(
					'type'  => 'dns',
					'value' => $domain,
				);
			},
			$cleanDomains
		);

		$orderResp = $this->signedPost(
			$this->getDirectoryUrl( 'newOrder' ),
			array( 'identifiers' => $identifiers ),
			$accountKey,
			$accountUrl
		);

		if ( $orderResp['code'] < 200 || $orderResp['code'] >= 300 || empty( $orderResp['headers']['location'] ) ) {
			throw new \RuntimeException( $this->extractError( $orderResp, 'Failed to create Let\'s Encrypt order.' ) );
		}

		$orderUrl       = $orderResp['headers']['location'];
		$orderBody      = $orderResp['json'];
		$jwk            = self::getJwk( $accountKey );
		$thumbprint     = self::computeThumbprint( $jwk );
		$httpChallenges = array();
		$dnsChallenges  = array();
		$authzUrls      = isset( $orderBody['authorizations'] ) && is_array( $orderBody['authorizations'] )
			? $orderBody['authorizations']
			: array();

		foreach ( $authzUrls as $authzUrl ) {
			$authzResp = $this->signedPost( $authzUrl, null, $accountKey, $accountUrl );
			$authz     = $authzResp['json'];
			$ident     = (string) ( $authz['identifier']['value'] ?? '' );
			$wildcard  = ! empty( $authz['wildcard'] );
			$status    = (string) ( $authz['status'] ?? '' );
			$challs    = isset( $authz['challenges'] ) && is_array( $authz['challenges'] ) ? $authz['challenges'] : array();

			foreach ( $challs as $ch ) {
				$type    = (string) ( $ch['type'] ?? '' );
				$token   = (string) ( $ch['token'] ?? '' );
				$url     = (string) ( $ch['url'] ?? '' );
				$keyAuth = self::buildKeyAuthorization( $token, $thumbprint );

				if ( $type === 'http-01' && ! $wildcard ) {
					$httpChallenges[] = array(
						'domain'  => $ident,
						'token'   => $token,
						'keyAuth' => $keyAuth,
						'url'     => $url,
						'status'  => $status,
					);
				} elseif ( $type === 'dns-01' ) {
					$dnsChallenges[] = array(
						'domain'   => $ident,
						'record'   => '_acme-challenge.' . $ident,
						'value'    => self::buildDnsDigest( $keyAuth ),
						'url'      => $url,
						'status'   => $status,
						'wildcard' => $wildcard,
					);
				}
			}
		}

		$state = array(
			'orderUrl'       => $orderUrl,
			'finalizeUrl'    => (string) ( $orderBody['finalize'] ?? '' ),
			'authorizations' => $authzUrls,
			'domains'        => $cleanDomains,
			'status'         => (string) ( $orderBody['status'] ?? 'pending' ),
			'httpChallenges' => $httpChallenges,
			'dnsChallenges'  => $dnsChallenges,
			'createdAt'      => gmdate( 'c' ),
		);

		update_option( self::STATE_OPTION, $state );
		return $state;
	}

	/**
	 * Trigger verification on challenges of the given type ('http-01' or 'dns-01') and poll status.
	 *
	 * @param string $method 'http-01' or 'dns-01'.
	 * @return array{valid: bool, status: string, message: string}
	 * @throws \RuntimeException On missing state or ACME error.
	 */
	public function verifyOrder( string $method ): array {
		$state = get_option( self::STATE_OPTION, array() );
		if ( ! is_array( $state ) || empty( $state['orderUrl'] ) ) {
			throw new \RuntimeException( 'No active SSL order found. Please start Step 1 again.' );
		}

		$accountKey = $this->loadOrCreateKey( $this->accountKeyFile, 2048 );
		$accountUrl = (string) get_option( $this->accountUrlOption, '' );
		$list       = $method === 'dns-01' ? ( $state['dnsChallenges'] ?? array() ) : ( $state['httpChallenges'] ?? array() );

		if ( empty( $list ) ) {
			throw new \RuntimeException( 'No matching verification challenges available for this order.' );
		}

		foreach ( $list as $ch ) {
			if ( ( $ch['status'] ?? '' ) === 'valid' || empty( $ch['url'] ) ) {
				continue;
			}
			$this->signedPost( (string) $ch['url'], new \stdClass(), $accountKey, $accountUrl );
		}

		// Poll order status briefly for validation completion.
		$status = 'pending';
		for ( $i = 0; $i < 8; $i++ ) {
			sleep( 2 );
			$orderResp = $this->signedPost( (string) $state['orderUrl'], null, $accountKey, $accountUrl );
			$status    = (string) ( $orderResp['json']['status'] ?? 'pending' );
			if ( in_array( $status, array( 'ready', 'valid', 'invalid' ), true ) ) {
				break;
			}
		}

		$state['status'] = $status;
		update_option( self::STATE_OPTION, $state );

		if ( $status === 'ready' || $status === 'valid' ) {
			return array(
				'valid'   => true,
				'status'  => $status,
				'message' => 'Domain ownership verified! Ready to issue your certificate.',
			);
		}

		return array(
			'valid'   => false,
			'status'  => $status,
			'message' => $status === 'invalid'
				? 'Verification failed. Double-check your file or DNS TXT record and try again.'
				: 'Verification is still pending. Please wait a moment and check again.',
		);
	}

	/**
	 * Finalize order with a fresh RSA domain key & CSR, download fullchain certificate.
	 *
	 * @return array<string, mixed>
	 * @throws \RuntimeException On error.
	 */
	public function finalizeOrder(): array {
		$state = get_option( self::STATE_OPTION, array() );
		if ( ! is_array( $state ) || empty( $state['finalizeUrl'] ) || empty( $state['domains'] ) ) {
			throw new \RuntimeException( 'No verified SSL order found.' );
		}

		Activator::ensureProtectedKeysDir();
		$accountKey = $this->loadOrCreateKey( $this->accountKeyFile, 2048 );
		$accountUrl = (string) get_option( $this->accountUrlOption, '' );
		$domainKey  = $this->loadOrCreateKey( 'private.pem', 2048 );
		$domains    = $state['domains'];

		$csrDer = $this->generateCsrDer( $domainKey, $domains );
		$fin    = $this->signedPost(
			(string) $state['finalizeUrl'],
			array( 'csr' => self::base64UrlEncode( $csrDer ) ),
			$accountKey,
			$accountUrl
		);

		if ( $fin['code'] < 200 || $fin['code'] >= 300 ) {
			throw new \RuntimeException( $this->extractError( $fin, 'Failed to finalize certificate order.' ) );
		}

		$certUrl = (string) ( $fin['json']['certificate'] ?? '' );
		$status  = (string) ( $fin['json']['status'] ?? '' );

		for ( $i = 0; $i < 10 && $certUrl === ''; $i++ ) {
			sleep( 2 );
			$poll    = $this->signedPost( (string) $state['orderUrl'], null, $accountKey, $accountUrl );
			$status  = (string) ( $poll['json']['status'] ?? '' );
			$certUrl = (string) ( $poll['json']['certificate'] ?? '' );
			if ( $status === 'invalid' ) {
				throw new \RuntimeException( 'Certificate order became invalid during finalization.' );
			}
		}

		if ( $certUrl === '' ) {
			throw new \RuntimeException( 'Timed out waiting for certificate URL from Let\'s Encrypt.' );
		}

		$certResp = $this->signedPost( $certUrl, null, $accountKey, $accountUrl );
		if ( $certResp['code'] !== 200 || trim( $certResp['body'] ) === '' ) {
			throw new \RuntimeException( 'Failed to download issued certificate.' );
		}

		$fullchain = trim( $certResp['body'] ) . "\n";
		$parts     = preg_split( '/(?<=-----END CERTIFICATE-----)\s*/', trim( $fullchain ), -1, PREG_SPLIT_NO_EMPTY );
		$leafCert  = isset( $parts[0] ) ? trim( $parts[0] ) . "\n" : $fullchain;
		$caBundle  = count( $parts ) > 1 ? trim( implode( "\n", array_slice( $parts, 1 ) ) ) . "\n" : '';

		@file_put_contents( $this->keysDir . DIRECTORY_SEPARATOR . 'certificate.crt', $leafCert );
		@file_put_contents( $this->keysDir . DIRECTORY_SEPARATOR . 'cabundle.crt', $caBundle );
		@file_put_contents( $this->keysDir . DIRECTORY_SEPARATOR . 'fullchain.pem', $fullchain );
		@chmod( $this->keysDir . DIRECTORY_SEPARATOR . 'private.pem', 0600 );
		@chmod( $this->keysDir . DIRECTORY_SEPARATOR . 'certificate.crt', 0644 );
		@chmod( $this->keysDir . DIRECTORY_SEPARATOR . 'cabundle.crt', 0644 );
		@chmod( $this->keysDir . DIRECTORY_SEPARATOR . 'fullchain.pem', 0644 );

		$state['status'] = 'valid';
		update_option( self::STATE_OPTION, $state );

		return $this->getLocalCertificateInfo();
	}

	/**
	 * Read local issued certificate metadata if present.
	 *
	 * @return array<string, mixed>
	 */
	public function getLocalCertificateInfo(): array {
		$certFile = $this->keysDir . DIRECTORY_SEPARATOR . 'certificate.crt';
		if ( ! is_file( $certFile ) ) {
			return array( 'exists' => false );
		}

		$pem  = (string) file_get_contents( $certFile );
		$info = @openssl_x509_parse( $pem );
		if ( ! is_array( $info ) ) {
			return array( 'exists' => false );
		}

		$validTo = (int) ( $info['validTo_time_t'] ?? 0 );
		return array(
			'exists'        => true,
			'subject'       => (string) ( $info['subject']['CN'] ?? '' ),
			'issuer'        => (string) ( $info['issuer']['O'] ?? $info['issuer']['CN'] ?? '' ),
			'validFrom'     => gmdate( 'Y-m-d', (int) ( $info['validFrom_time_t'] ?? 0 ) ),
			'validTo'       => gmdate( 'Y-m-d', $validTo ),
			'daysRemaining' => (int) floor( ( $validTo - time() ) / 86400 ),
			'sans'          => SslAuditor::parseSans( (string) ( $info['extensions']['subjectAltName'] ?? '' ) ),
			'hasCaBundle'   => is_file( $this->keysDir . DIRECTORY_SEPARATOR . 'cabundle.crt' ) && filesize( $this->keysDir . DIRECTORY_SEPARATOR . 'cabundle.crt' ) > 0,
		);
	}

	/**
	 * Read one of the generated certificate files safely.
	 *
	 * @param string $type 'cert' | 'key' | 'ca' | 'fullchain'.
	 * @return string
	 */
	public function readCertificateFile( string $type ): string {
		$map = array(
			'cert'      => 'certificate.crt',
			'key'       => 'private.pem',
			'ca'        => 'cabundle.crt',
			'fullchain' => 'fullchain.pem',
		);

		if ( ! isset( $map[ $type ] ) ) {
			return '';
		}

		$path = $this->keysDir . DIRECTORY_SEPARATOR . $map[ $type ];
		return is_file( $path ) ? (string) file_get_contents( $path ) : '';
	}

	/**
	 * Delete local generated certificate files and order state.
	 *
	 * @return void
	 */
	public function deleteLocalCertificate(): void {
		foreach ( array( 'certificate.crt', 'private.pem', 'cabundle.crt', 'fullchain.pem' ) as $file ) {
			$path = $this->keysDir . DIRECTORY_SEPARATOR . $file;
			if ( is_file( $path ) ) {
				@unlink( $path );
			}
		}
		delete_option( self::STATE_OPTION );
	}

	/**
	 * Fetch ACME directory URL.
	 *
	 * @param string $key Directory entry key.
	 * @return string
	 */
	private function getDirectoryUrl( string $key ): string {
		if ( $this->directory === null ) {
			$resp = wp_remote_get( $this->directoryUrl, array( 'timeout' => 15 ) );
			if ( is_wp_error( $resp ) ) {
				throw new \RuntimeException( 'Could not reach Let\'s Encrypt directory: ' . $resp->get_error_message() );
			}
			$decoded = json_decode( (string) wp_remote_retrieve_body( $resp ), true );
			if ( ! is_array( $decoded ) ) {
				throw new \RuntimeException( 'Invalid response from Let\'s Encrypt directory.' );
			}
			$this->directory = $decoded;
		}

		if ( empty( $this->directory[ $key ] ) ) {
			throw new \RuntimeException( 'ACME directory missing endpoint: ' . $key );
		}

		return (string) $this->directory[ $key ];
	}

	/**
	 * Fetch a fresh Replay-Nonce header from ACME server.
	 *
	 * @return string
	 */
	private function getNonce(): string {
		if ( $this->lastNonce !== '' ) {
			$nonce           = $this->lastNonce;
			$this->lastNonce = '';
			return $nonce;
		}

		$resp = wp_remote_head( $this->getDirectoryUrl( 'newNonce' ), array( 'timeout' => 15 ) );
		if ( is_wp_error( $resp ) ) {
			throw new \RuntimeException( 'Could not fetch ACME nonce: ' . $resp->get_error_message() );
		}

		$nonce = (string) wp_remote_retrieve_header( $resp, 'replay-nonce' );
		if ( $nonce === '' ) {
			throw new \RuntimeException( 'Let\'s Encrypt did not return a Replay-Nonce header.' );
		}
		return $nonce;
	}

	/**
	 * Create or retrieve ACME account URL.
	 *
	 * @param \OpenSSLAsymmetricKey|resource $accountKey Account RSA key.
	 * @param string                         $email      Contact email.
	 * @return string Account kid URL.
	 */
	private function createOrLoadAccount( $accountKey, string $email ): string {
		$payload = array(
			'termsOfServiceAgreed' => true,
			'contact'              => array( 'mailto:' . sanitize_email( $email ) ),
		);

		$resp = $this->signedPost( $this->getDirectoryUrl( 'newAccount' ), $payload, $accountKey, null );
		if ( $resp['code'] < 200 || $resp['code'] >= 300 || empty( $resp['headers']['location'] ) ) {
			throw new \RuntimeException( $this->extractError( $resp, 'Failed to register Let\'s Encrypt account.' ) );
		}

		$kid = $resp['headers']['location'];
		update_option( $this->accountUrlOption, $kid );
		return $kid;
	}

	/**
	 * Perform RS256 JWS signed POST request (with automatic badNonce retry).
	 *
	 * @param string                         $url        Target URL.
	 * @param mixed                          $payload    Payload array/object, or null for POST-as-GET.
	 * @param \OpenSSLAsymmetricKey|resource $privateKey RSA signing key.
	 * @param string|null                    $kid        Account URL kid (null uses embedded jwk).
	 * @param int                            $attempt    Retry counter.
	 * @return array{code: int, headers: array<string, string>, body: string, json: array<string, mixed>}
	 */
	private function signedPost( string $url, $payload, $privateKey, ?string $kid, int $attempt = 0 ): array {
		$protected = array(
			'alg'   => 'RS256',
			'nonce' => $this->getNonce(),
			'url'   => $url,
		);

		if ( $kid !== null && $kid !== '' ) {
			$protected['kid'] = $kid;
		} else {
			$protected['jwk'] = self::getJwk( $privateKey );
		}

		$protectedB64 = self::base64UrlEncode( (string) wp_json_encode( $protected, JSON_UNESCAPED_SLASHES ) );
		$payloadB64   = $payload === null ? '' : self::base64UrlEncode( (string) wp_json_encode( $payload, JSON_UNESCAPED_SLASHES ) );
		$signingInput = $protectedB64 . '.' . $payloadB64;

		$signature = '';
		if ( ! openssl_sign( $signingInput, $signature, $privateKey, OPENSSL_ALGO_SHA256 ) ) {
			throw new \RuntimeException( 'OpenSSL JWS signing failed.' );
		}

		$body = (string) wp_json_encode(
			array(
				'protected' => $protectedB64,
				'payload'   => $payloadB64,
				'signature' => self::base64UrlEncode( $signature ),
			)
		);

		$resp = wp_remote_post(
			$url,
			array(
				'timeout' => 20,
				'headers' => array( 'Content-Type' => 'application/jose+json' ),
				'body'    => $body,
			)
		);

		if ( is_wp_error( $resp ) ) {
			throw new \RuntimeException( 'ACME HTTP error: ' . $resp->get_error_message() );
		}

		$headersRaw = wp_remote_retrieve_headers( $resp );
		$headers    = array();
		$iter       = ( is_object( $headersRaw ) && method_exists( $headersRaw, 'getAll' ) ) ? $headersRaw->getAll() : (array) $headersRaw;
		foreach ( $iter as $k => $v ) {
			$headers[ strtolower( (string) $k ) ] = is_array( $v ) ? (string) end( $v ) : (string) $v;
		}

		if ( ! empty( $headers['replay-nonce'] ) ) {
			$this->lastNonce = $headers['replay-nonce'];
		}

		$rawBody = (string) wp_remote_retrieve_body( $resp );
		$json    = json_decode( $rawBody, true );
		$code    = (int) wp_remote_retrieve_response_code( $resp );

		if (
			$attempt < 2 &&
			is_array( $json ) &&
			isset( $json['type'] ) &&
			strpos( (string) $json['type'], 'badNonce' ) !== false
		) {
			return $this->signedPost( $url, $payload, $privateKey, $kid, $attempt + 1 );
		}

		return array(
			'code'    => $code,
			'headers' => $headers,
			'body'    => $rawBody,
			'json'    => is_array( $json ) ? $json : array(),
		);
	}

	/**
	 * Load existing RSA private key or generate a new one.
	 *
	 * @param string $filename Key filename inside protected dir.
	 * @param int    $bits     RSA bit size.
	 * @return \OpenSSLAsymmetricKey|resource
	 */
	private function loadOrCreateKey( string $filename, int $bits ) {
		$path = $this->keysDir . DIRECTORY_SEPARATOR . $filename;
		if ( is_file( $path ) ) {
			$key = openssl_pkey_get_private( (string) file_get_contents( $path ) );
			if ( $key !== false ) {
				return $key;
			}
		}

		$key = openssl_pkey_new(
			array(
				'private_key_bits' => $bits,
				'private_key_type' => OPENSSL_KEYTYPE_RSA,
			)
		);
		if ( $key === false ) {
			throw new \RuntimeException( 'Failed to generate RSA private key.' );
		}

		$pem = '';
		openssl_pkey_export( $key, $pem );
		@file_put_contents( $path, $pem );
		@chmod( $path, 0600 );

		return $key;
	}

	/**
	 * Generate DER-encoded CSR with SAN extension for all requested domains.
	 *
	 * @param \OpenSSLAsymmetricKey|resource $domainKey Private key.
	 * @param array<int, string>             $domains   SAN domains.
	 * @return string DER bytes.
	 */
	private function generateCsrDer( $domainKey, array $domains ): string {
		$sanList = implode(
			',',
			array_map(
				static function ( string $d ): string {
					return 'DNS:' . $d;
				},
				$domains
			)
		);

		$tmpConfig = tempnam( sys_get_temp_dir(), 'sslkit_cnf_' );
		if ( $tmpConfig === false ) {
			throw new \RuntimeException( 'Could not create temporary OpenSSL config.' );
		}

		$config = "[req]\n"
			. "distinguished_name = req_distinguished_name\n"
			. "req_extensions = v3_req\n"
			. "prompt = no\n"
			. "[req_distinguished_name]\n"
			. 'CN = ' . $domains[0] . "\n"
			. "[v3_req]\n"
			. "basicConstraints = CA:FALSE\n"
			. 'subjectAltName = ' . $sanList . "\n";

		file_put_contents( $tmpConfig, $config );

		$csr = openssl_csr_new(
			array( 'commonName' => $domains[0] ),
			$domainKey,
			array(
				'digest_alg'       => 'sha256',
				'req_extensions'   => 'v3_req',
				'config'           => $tmpConfig,
				'private_key_type' => OPENSSL_KEYTYPE_RSA,
			)
		);
		@unlink( $tmpConfig );

		if ( $csr === false ) {
			throw new \RuntimeException( 'Failed to generate CSR.' );
		}

		$pem = '';
		openssl_csr_export( $csr, $pem );
		$pem = (string) preg_replace( '/-----(BEGIN|END) (?:NEW )?CERTIFICATE REQUEST-----|\s+/', '', $pem );
		$der = base64_decode( $pem, true );
		if ( $der === false ) {
			throw new \RuntimeException( 'Failed to decode CSR to DER format.' );
		}
		return $der;
	}

	/**
	 * Extract human-readable error message from ACME response.
	 *
	 * @param array<string, mixed> $resp     ACME response.
	 * @param string               $fallback Fallback message.
	 * @return string
	 */
	private function extractError( array $resp, string $fallback ): string {
		if ( ! empty( $resp['json']['detail'] ) ) {
			return (string) $resp['json']['detail'];
		}
		return $fallback;
	}
}
