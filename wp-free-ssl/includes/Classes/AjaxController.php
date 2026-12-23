<?php
/**
 * Nonce- and capability-guarded AJAX endpoints for the SSLKit admin SPA.
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class AjaxController {

	public const NONCE_ACTION = 'sslkit_ajax_nonce';

	/**
	 * Register all wp_ajax hooks.
	 *
	 * @return void
	 */
	public function registerAjax(): void {
		$actions = array(
			'sslkit_get_state'          => 'getState',
			'sslkit_run_audit'          => 'runAudit',
			'sslkit_preflight_https'    => 'preflightHttps',
			'sslkit_save_settings'      => 'saveSettings',
			'sslkit_revert_http'        => 'revertHttp',
			'sslkit_scan_mixed_content' => 'scanMixedContent',
			'sslkit_send_test_alert'    => 'sendTestAlert',
			'sslkit_acme_start_order'   => 'acmeStartOrder',
			'sslkit_acme_place_http'    => 'acmePlaceHttp',
			'sslkit_acme_check_dns'     => 'acmeCheckDns',
			'sslkit_acme_verify'        => 'acmeVerify',
			'sslkit_acme_finalize'      => 'acmeFinalize',
			'sslkit_acme_fetch_file'    => 'acmeFetchFile',
			'sslkit_acme_fetch_bundle'  => 'acmeFetchBundle',
			'sslkit_acme_delete_cert'   => 'acmeDeleteCert',
			'sslkit_cpanel_install'     => 'cpanelInstall',
			'sslkit_cpanel_api_install' => 'cpanelApiInstall',
			'sslkit_run_diagnostics'    => 'runDiagnostics',
			'sslkit_export_settings'    => 'exportSettings',
			'sslkit_import_settings'    => 'importSettings',
			'sslkit_regenerate_token'   => 'regenerateToken',
			'sslkit_client_report'      => 'clientReport',
			'sslkit_install_sibling'    => 'installSibling',
			'sslkit_activate_sibling'   => 'activateSibling',
			'sslkit_dismiss_promo'      => 'dismissPromo',
		);

		foreach ( $actions as $hook => $method ) {
			add_action( 'wp_ajax_' . $hook, array( $this, $method ) );
		}
	}

	/**
	 * Enforce nonce and manage_options capability.
	 *
	 * @return void
	 */
	private function authorize(): void {
		check_ajax_referer( self::NONCE_ACTION, 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => 'Unauthorized.' ), 403 );
		}
	}

	/**
	 * Enforce Pro license on premium AJAX actions.
	 *
	 * @return void
	 */
	private function requirePro(): void {
		if ( ! OptionsManager::isPro() ) {
			wp_send_json_error(
				array(
					'message' => 'This feature requires SSLKit Pro (one-time Lifetime license).',
					'code'    => 'pro_required',
				),
				403
			);
		}
	}

	/**
	 * Read JSON or form-encoded payload.
	 *
	 * @return array<string, mixed>
	 */
	private function getPayload(): array {
		if ( isset( $_POST['payload'] ) && is_string( $_POST['payload'] ) ) {
			$decoded = json_decode( wp_unslash( $_POST['payload'] ), true );
			if ( is_array( $decoded ) ) {
				return $decoded;
			}
		}
		return wp_unslash( $_POST );
	}

	public function getState(): void {
		$this->authorize();
		$settings = OptionsManager::getAll();
		$isPro    = OptionsManager::isPro();
		$acme     = new AcmeClient( null, null, ! empty( $settings['acme_staging'] ) );
		$cpanel   = new CpanelInstaller();
		$auditor  = new SslAuditor();
		$managed  = HtaccessManager::buildRules( $settings, $isPro );

		wp_send_json_success(
			array(
				'settings'          => $settings,
				'audit'             => $auditor->runAudit( false ),
				'localCert'         => $acme->getLocalCertificateInfo(),
				'acmeState'         => get_option( AcmeClient::STATE_OPTION, null ),
				'cpanelAvailable'   => $cpanel->isUapiAvailable(),
				'htaccessWritable'  => HtaccessManager::isWritable(),
				'htaccessSnippet'   => $managed !== '' ? $managed : HttpsManager::getHtaccessSnippet(),
				'nginxSnippet'      => HtaccessManager::buildNginxSnippet( $settings, $isPro ),
				'siteUrlsLocked'    => defined( 'WP_HOME' ) || defined( 'WP_SITEURL' ),
				'homeUrl'           => (string) home_url(),
				'siteUrl'           => (string) site_url(),
				'lastCronRun'       => (string) get_option( ExpiryMonitor::LAST_RUN_OPTION, '' ),
				'healthEndpointUrl' => rest_url( HealthEndpoint::REST_NAMESPACE . HealthEndpoint::REST_ROUTE ),
				'diagnostics'       => SettingsTransfer::getEnvironmentDiagnostics(),
			)
		);
	}

	public function runAudit(): void {
		$this->authorize();
		$auditor = new SslAuditor();
		wp_send_json_success( $auditor->runAudit( true ) );
	}

	public function preflightHttps(): void {
		$this->authorize();
		$domain  = (string) parse_url( home_url(), PHP_URL_HOST );
		$auditor = new SslAuditor();
		$check   = $auditor->preflightHttpsCheck( $domain );
		unset( $check['body'], $check['headers'] );
		wp_send_json_success( $check );
	}

	public function saveSettings(): void {
		$this->authorize();
		$payload = $this->getPayload();
		$input   = isset( $payload['settings'] ) && is_array( $payload['settings'] ) ? $payload['settings'] : $payload;

		if ( empty( $input['health_endpoint_token'] ) ) {
			$existing                       = OptionsManager::get( 'health_endpoint_token', '' );
			$input['health_endpoint_token'] = $existing !== '' ? $existing : OptionsManager::generateToken();
		}

		// Optionally run pre-flight guard before turning force_https on for the first time.
		$wasForced = (bool) OptionsManager::get( 'force_https', false );
		$nowForced = ! empty( $input['force_https'] );
		if ( ! $wasForced && $nowForced && empty( $payload['skipPreflight'] ) ) {
			$domain  = (string) parse_url( home_url(), PHP_URL_HOST );
			$auditor = new SslAuditor();
			$check   = $auditor->preflightHttpsCheck( $domain );
			if ( empty( $check['reachable'] ) ) {
				wp_send_json_error(
					array(
						'message' => 'Pre-flight check failed: HTTPS is not reachable on your domain yet. Enable SSL on your host or generate a certificate first to avoid locking yourself out.',
						'code'    => 'preflight_failed',
					),
					400
				);
			}
		}

		$saved = OptionsManager::save( $input );
		$isPro = OptionsManager::isPro();

		// Optional 1-click upgrade of home and siteurl when Force HTTPS is active.
		if ( ! empty( $saved['force_https'] ) && ! empty( $saved['update_site_urls'] ) && ! defined( 'WP_HOME' ) && ! defined( 'WP_SITEURL' ) ) {
			foreach ( array( 'home', 'siteurl' ) as $opt ) {
				$current = (string) get_option( $opt, '' );
				if ( stripos( $current, 'http://' ) === 0 ) {
					update_option( $opt, 'https://' . substr( $current, 7 ) );
				}
			}
		}

		$htaccessStatus = HtaccessManager::sync( $saved, $isPro );
		$managed        = HtaccessManager::buildRules( $saved, $isPro );
		delete_transient( OptionsManager::LAST_AUDIT_TRANSIENT );

		wp_send_json_success(
			array(
				'settings'        => $saved,
				'htaccessStatus'  => $htaccessStatus,
				'htaccessSnippet' => $managed !== '' ? $managed : HttpsManager::getHtaccessSnippet(),
				'nginxSnippet'    => HtaccessManager::buildNginxSnippet( $saved, $isPro ),
				'homeUrl'         => (string) home_url(),
				'siteUrl'         => (string) site_url(),
				'message'         => $htaccessStatus['written']
					? 'Settings saved and .htaccess updated.'
					: ( ! empty( $saved['write_htaccess_rules'] ) ? 'Settings saved. ' . $htaccessStatus['message'] : 'Settings saved.' ),
			)
		);
	}

	public function revertHttp(): void {
		$this->authorize();
		$payload    = $this->getPayload();
		$revertUrls = ! array_key_exists( 'revertUrls', $payload ) || ! empty( $payload['revertUrls'] );

		$saved = OptionsManager::save(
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

		if ( $revertUrls && ! defined( 'WP_HOME' ) && ! defined( 'WP_SITEURL' ) ) {
			foreach ( array( 'home', 'siteurl' ) as $opt ) {
				$current = (string) get_option( $opt, '' );
				if ( stripos( $current, 'https://' ) === 0 ) {
					update_option( $opt, 'http://' . substr( $current, 8 ) );
				}
			}
		}

		delete_transient( OptionsManager::LAST_AUDIT_TRANSIENT );

		wp_send_json_success(
			array(
				'settings'        => $saved,
				'htaccessSnippet' => HttpsManager::getHtaccessSnippet(),
				'nginxSnippet'    => HtaccessManager::buildNginxSnippet( $saved, OptionsManager::isPro() ),
				'homeUrl'         => (string) home_url(),
				'siteUrl'         => (string) site_url(),
				'message'         => 'Force HTTPS, HSTS, and managed .htaccess rules have been disabled safely.',
			)
		);
	}

	public function scanMixedContent(): void {
		$this->authorize();
		$this->requirePro();
		$scanner = new MixedContentScanner();
		wp_send_json_success( $scanner->scan() );
	}

	public function sendTestAlert(): void {
		$this->authorize();
		$this->requirePro();
		$monitor = new ExpiryMonitor();
		wp_send_json_success( $monitor->sendTestAlert() );
	}

	public function acmeStartOrder(): void {
		$this->authorize();
		$payload    = $this->getPayload();
		$domain     = strtolower( trim( (string) ( $payload['domain'] ?? '' ) ) );
		$domain     = (string) preg_replace( '#^https?://#i', '', $domain );
		$domain     = (string) preg_replace( '#/.*$#', '', $domain );
		$domain     = (string) preg_replace( '/^www\./i', '', $domain );
		$email      = sanitize_email( (string) ( $payload['email'] ?? '' ) );
		$includeWww = ! empty( $payload['includeWww'] );
		$wildcard   = ! empty( $payload['wildcard'] );
		$staging    = ! empty( $payload['staging'] );

		if ( $wildcard && ! OptionsManager::isPro() ) {
			$this->requirePro();
		}

		if ( ! OptionsManager::isValidDomain( $domain ) ) {
			wp_send_json_error( array( 'message' => 'Please enter a valid domain name (e.g., example.com).' ), 400 );
		}
		if ( ! is_email( $email ) ) {
			wp_send_json_error( array( 'message' => 'Please enter a valid email address for Let\'s Encrypt.' ), 400 );
		}

		$domains = array( $domain );
		if ( $wildcard ) {
			$domains[] = '*.' . $domain;
		} elseif ( $includeWww ) {
			$domains[] = 'www.' . $domain;
		}

		OptionsManager::save(
			array(
				'acme_domain'      => $domain,
				'acme_email'       => $email,
				'acme_include_www' => $includeWww,
				'wildcard_enabled' => $wildcard,
				'acme_staging'     => $staging,
			)
		);

		try {
			$acme  = new AcmeClient( null, null, $staging );
			$order = $acme->startOrder( $email, $domains );
			wp_send_json_success( $order );
		} catch ( \Throwable $e ) {
			wp_send_json_error( array( 'message' => $e->getMessage() ), 500 );
		}
	}

	public function acmePlaceHttp(): void {
		$this->authorize();
		$state = get_option( AcmeClient::STATE_OPTION, array() );
		if ( ! is_array( $state ) || empty( $state['httpChallenges'] ) ) {
			wp_send_json_error( array( 'message' => 'No HTTP-01 challenges found for this order.' ), 400 );
		}

		$acme   = new AcmeClient();
		$result = $acme->placeHttpChallengeFiles( $state['httpChallenges'] );
		wp_send_json_success( $result );
	}

	public function acmeCheckDns(): void {
		$this->authorize();
		$state = get_option( AcmeClient::STATE_OPTION, array() );
		if ( ! is_array( $state ) || empty( $state['dnsChallenges'] ) ) {
			wp_send_json_error( array( 'message' => 'No DNS-01 challenges found for this order.' ), 400 );
		}

		$acme    = new AcmeClient();
		$results = $acme->checkDnsChallenges( $state['dnsChallenges'] );
		$allOk   = true;
		foreach ( $results as $row ) {
			if ( empty( $row['propagated'] ) ) {
				$allOk = false;
				break;
			}
		}

		wp_send_json_success(
			array(
				'allPropagated' => $allOk,
				'records'       => $results,
				'message'       => $allOk
					? 'All DNS TXT records are propagated and ready to verify!'
					: 'Some DNS TXT records have not propagated yet. Wait 1–2 minutes and check again.',
			)
		);
	}

	public function acmeVerify(): void {
		$this->authorize();
		$payload = $this->getPayload();
		$method  = ( (string) ( $payload['method'] ?? 'http-01' ) ) === 'dns-01' ? 'dns-01' : 'http-01';
		$staging = (bool) OptionsManager::get( 'acme_staging', false );

		try {
			$acme   = new AcmeClient( null, null, $staging );
			$result = $acme->verifyOrder( $method );
			wp_send_json_success( $result );
		} catch ( \Throwable $e ) {
			wp_send_json_error( array( 'message' => $e->getMessage() ), 500 );
		}
	}

	public function acmeFinalize(): void {
		$this->authorize();
		$staging = (bool) OptionsManager::get( 'acme_staging', false );
		try {
			$acme = new AcmeClient( null, null, $staging );
			$info = $acme->finalizeOrder();
			delete_transient( OptionsManager::LAST_AUDIT_TRANSIENT );
			wp_send_json_success(
				array(
					'localCert' => $info,
					'message'   => $staging
						? 'Staging test certificate issued (not trusted by browsers — disable Test Mode for live SSL).'
						: 'SSL certificate issued and stored securely!',
				)
			);
		} catch ( \Throwable $e ) {
			wp_send_json_error( array( 'message' => $e->getMessage() ), 500 );
		}
	}

	public function acmeFetchFile(): void {
		$this->authorize();
		$payload = $this->getPayload();
		$type    = (string) ( $payload['type'] ?? 'cert' );
		$acme    = new AcmeClient();
		$content = $acme->readCertificateFile( $type );

		if ( $content === '' ) {
			wp_send_json_error( array( 'message' => 'Certificate file not found.' ), 404 );
		}

		wp_send_json_success(
			array(
				'type'    => $type,
				'content' => $content,
			)
		);
	}

	public function acmeFetchBundle(): void {
		$this->authorize();
		$acme   = new AcmeClient();
		$bundle = array(
			'certificate.crt' => $acme->readCertificateFile( 'cert' ),
			'private.pem'     => $acme->readCertificateFile( 'key' ),
			'cabundle.crt'    => $acme->readCertificateFile( 'ca' ),
			'fullchain.pem'   => $acme->readCertificateFile( 'fullchain' ),
		);
		if ( $bundle['certificate.crt'] === '' ) {
			wp_send_json_error( array( 'message' => 'No local certificate found to bundle.' ), 404 );
		}
		wp_send_json_success( array( 'files' => $bundle ) );
	}

	public function acmeDeleteCert(): void {
		$this->authorize();
		$acme = new AcmeClient();
		$acme->deleteLocalCertificate();
		wp_send_json_success( array( 'message' => 'Local certificate files removed.' ) );
	}

	public function cpanelInstall(): void {
		$this->authorize();
		$acme   = new AcmeClient();
		$cpanel = new CpanelInstaller();
		$domain = (string) OptionsManager::get( 'acme_domain', '' );

		if ( $domain === '' ) {
			$domain = (string) preg_replace( '/^www\./i', '', (string) parse_url( home_url(), PHP_URL_HOST ) );
		}

		$result = $cpanel->installViaUapi(
			$domain,
			$acme->readCertificateFile( 'cert' ),
			$acme->readCertificateFile( 'key' ),
			$acme->readCertificateFile( 'ca' )
		);

		if ( $result['success'] ) {
			delete_transient( OptionsManager::LAST_AUDIT_TRANSIENT );
			wp_send_json_success( $result );
		} else {
			wp_send_json_error( $result, 500 );
		}
	}

	public function cpanelApiInstall(): void {
		$this->authorize();
		$payload  = $this->getPayload();
		$host     = (string) ( $payload['host'] ?? '' );
		$username = (string) ( $payload['username'] ?? '' );
		$apiToken = (string) ( $payload['apiToken'] ?? '' );
		$domain   = (string) OptionsManager::get( 'acme_domain', '' );

		if ( $domain === '' ) {
			$domain = (string) preg_replace( '/^www\./i', '', (string) parse_url( home_url(), PHP_URL_HOST ) );
		}

		$acme   = new AcmeClient();
		$cpanel = new CpanelInstaller();
		$result = $cpanel->installViaApiToken(
			$host,
			$username,
			$apiToken,
			$domain,
			$acme->readCertificateFile( 'cert' ),
			$acme->readCertificateFile( 'key' ),
			$acme->readCertificateFile( 'ca' )
		);

		if ( $result['success'] ) {
			delete_transient( OptionsManager::LAST_AUDIT_TRANSIENT );
			wp_send_json_success( $result );
		} else {
			wp_send_json_error( $result, 400 );
		}
	}

	public function runDiagnostics(): void {
		$this->authorize();
		wp_send_json_success(
			array(
				'diagnostics' => SettingsTransfer::getEnvironmentDiagnostics(),
			)
		);
	}

	public function exportSettings(): void {
		$this->authorize();
		wp_send_json_success( SettingsTransfer::exportSettings() );
	}

	public function importSettings(): void {
		$this->authorize();
		$payload = $this->getPayload();
		$result  = SettingsTransfer::importSettings( $payload );
		if ( ! $result['success'] ) {
			wp_send_json_error( $result, 400 );
		}
		wp_send_json_success( $result );
	}

	public function regenerateToken(): void {
		$this->authorize();
		$this->requirePro();
		$token = OptionsManager::generateToken();
		OptionsManager::save( array( 'health_endpoint_token' => $token ) );
		wp_send_json_success( array( 'token' => $token ) );
	}

	public function clientReport(): void {
		$this->authorize();
		$this->requirePro();
		wp_send_json_success( SettingsTransfer::buildClientReport() );
	}

	public function installSibling(): void {
		CrossPromo::ajaxInstallSibling();
	}

	public function activateSibling(): void {
		CrossPromo::ajaxActivateSibling();
	}

	public function dismissPromo(): void {
		CrossPromo::ajaxDismissPromo();
	}
}
