<?php
/**
 * Daily SSL expiry monitoring, Email/Slack/Discord/Webhook alerts, and conditional WP Dashboard Widget.
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ExpiryMonitor {

	public const CRON_HOOK = 'sslkit_daily_ssl_check';

	public const LAST_RUN_OPTION = 'sslkit_last_cron_run';

	/**
	 * Register cron and dashboard hooks.
	 *
	 * @return void
	 */
	public function registerHooks(): void {
		add_action( self::CRON_HOOK, array( $this, 'runDailyCheck' ) );
		add_action( 'wp_dashboard_setup', array( $this, 'registerConditionalWidget' ) );
	}

	/**
	 * Execute daily SSL health check, alert dispatch, and optional auto-renewal.
	 *
	 * @return array<string, mixed>
	 */
	public function runDailyCheck(): array {
		$auditor = new SslAuditor();
		$audit   = $auditor->runAudit( true );
		update_option( self::LAST_RUN_OPTION, gmdate( 'c' ) );

		$cert = $audit['layers']['certificate'] ?? array();
		$days = isset( $cert['daysRemaining'] ) ? (int) $cert['daysRemaining'] : null;

		if ( ! OptionsManager::isPro() ) {
			return array(
				'checked' => true,
				'days'    => $days,
				'alerted' => false,
			);
		}

		$settings = OptionsManager::getAll();
		$alerted  = false;

		if ( ! empty( $settings['expiry_alerts_enabled'] ) && $days !== null ) {
			$thresholds = is_array( $settings['expiry_alert_days'] ) ? $settings['expiry_alert_days'] : array( 30, 14, 7, 3 );
			rsort( $thresholds );
			$lastSent = (array) get_option( OptionsManager::LAST_ALERT_OPTION, array() );

			foreach ( $thresholds as $threshold ) {
				$tKey = (string) $threshold;
				if ( $days <= $threshold && empty( $lastSent[ $tKey ] ) ) {
					$this->dispatchAlert(
						$audit,
						sprintf(
							'[SSLKit] SSL certificate for %s expires in %d day%s',
							$audit['domain'],
							$days,
							$days === 1 ? '' : 's'
						)
					);
					$lastSent[ $tKey ] = gmdate( 'c' );
					update_option( OptionsManager::LAST_ALERT_OPTION, $lastSent );
					$alerted = true;
					break;
				}
			}

			// Reset alert markers once certificate is renewed (> 45 days).
			if ( $days > 45 && ! empty( $lastSent ) ) {
				delete_option( OptionsManager::LAST_ALERT_OPTION );
			}
		}

		// Optional auto-renewal via cPanel UAPI when cert was issued by SSLKit.
		if ( ! empty( $settings['auto_renew_enabled'] ) && $days !== null && $days <= 30 ) {
			$acme  = new AcmeClient();
			$local = $acme->getLocalCertificateInfo();
			$cp    = new CpanelInstaller();
			if ( ! empty( $local['exists'] ) && $cp->isUapiAvailable() ) {
				$this->attemptAutoRenew( $acme, $cp, $settings );
			}
		}

		return array(
			'checked' => true,
			'days'    => $days,
			'alerted' => $alerted,
		);
	}

	/**
	 * Send a test email & webhook alert from the admin UI.
	 *
	 * @return array{emailSent: bool, webhookSent: bool, message: string}
	 */
	public function sendTestAlert(): array {
		$auditor = new SslAuditor();
		$audit   = $auditor->runAudit( false );
		$subject = sprintf( '[SSLKit Test Alert] SSL status for %s', $audit['domain'] );
		$result  = $this->dispatchAlert( $audit, $subject );

		$parts = array();
		if ( $result['emailSent'] ) {
			$parts[] = 'test email sent';
		}
		if ( $result['webhookSent'] ) {
			$parts[] = 'webhook delivered';
		}

		return array(
			'emailSent'   => $result['emailSent'],
			'webhookSent' => $result['webhookSent'],
			'message'     => ! empty( $parts )
				? 'Success: ' . implode( ' and ', $parts ) . '.'
				: 'No alert channel succeeded. Verify your email address or webhook URL.',
		);
	}

	/**
	 * Register WP Admin Dashboard widget ONLY when SSL is missing or expiring in <= 14 days.
	 *
	 * @return void
	 */
	public function registerConditionalWidget(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$cached = get_transient( OptionsManager::LAST_AUDIT_TRANSIENT );
		if ( ! is_array( $cached ) ) {
			return;
		}

		$cert = $cached['layers']['certificate'] ?? array();
		$days = isset( $cert['daysRemaining'] ) ? (int) $cert['daysRemaining'] : null;

		$needsAttention = empty( $cert['isValid'] ) || ( $days !== null && $days <= 14 );
		if ( ! $needsAttention ) {
			return;
		}

		wp_add_dashboard_widget(
			'sslkit_expiry_warning',
			'SSLKit — SSL Attention Required',
			array( $this, 'renderWidget' )
		);
	}

	/**
	 * Render warning dashboard widget.
	 *
	 * @return void
	 */
	public function renderWidget(): void {
		$cached = get_transient( OptionsManager::LAST_AUDIT_TRANSIENT );
		$cert   = is_array( $cached ) ? ( $cached['layers']['certificate'] ?? array() ) : array();
		$detail = (string) ( $cert['detail'] ?? 'Your SSL certificate needs attention.' );
		$url    = admin_url( 'admin.php?page=wp-free-ssl.php' );

		echo '<p style="margin:0 0 10px;">' . esc_html( $detail ) . '</p>';
		echo '<a class="button button-primary" href="' . esc_url( $url ) . '">Open SSLKit Audit</a>';
	}

	/**
	 * Send email + webhook notification.
	 *
	 * @param array<string, mixed> $audit   Audit array.
	 * @param string               $subject Subject line.
	 * @return array{emailSent: bool, webhookSent: bool}
	 */
	private function dispatchAlert( array $audit, string $subject ): array {
		$settings    = OptionsManager::getAll();
		$cert        = $audit['layers']['certificate'] ?? array();
		$days        = isset( $cert['daysRemaining'] ) ? (int) $cert['daysRemaining'] : 'Unknown';
		$issuer      = (string) ( $cert['issuer'] ?? 'Unknown' );
		$validTo     = (string) ( $cert['validTo'] ?? 'Unknown' );
		$emailSent   = false;
		$webhookSent = false;

		$body = sprintf(
			"Domain: %s\nStatus: %s\nIssuer: %s\nDays Remaining: %s\nExpires On: %s\n\nOpen SSLKit: %s",
			(string) ( $audit['domain'] ?? '' ),
			(string) ( $audit['overallStatus'] ?? '' ),
			$issuer,
			(string) $days,
			$validTo,
			admin_url( 'admin.php?page=wp-free-ssl.php' )
		);

		$email = (string) ( $settings['expiry_alert_email'] ?? '' );
		if ( $email !== '' && is_email( $email ) ) {
			$emailSent = (bool) wp_mail( $email, $subject, $body );
		}

		$webhook = (string) ( $settings['expiry_alert_webhook'] ?? '' );
		if ( $webhook !== '' ) {
			$payload = array(
				'text'           => $subject . "\n" . $body, // Slack-compatible.
				'content'        => $subject . "\n" . $body, // Discord-compatible.
				'domain'         => $audit['domain'] ?? '',
				'days_remaining' => $days,
				'valid_to'       => $validTo,
				'issuer'         => $issuer,
				'source'         => 'sslkit',
			);

			$resp = wp_remote_post(
				$webhook,
				array(
					'timeout' => 10,
					'headers' => array( 'Content-Type' => 'application/json' ),
					'body'    => (string) wp_json_encode( $payload ),
				)
			);
			$code        = is_wp_error( $resp ) ? 0 : (int) wp_remote_retrieve_response_code( $resp );
			$webhookSent = $code >= 200 && $code < 300;
		}

		return array(
			'emailSent'   => $emailSent,
			'webhookSent' => $webhookSent,
		);
	}

	/**
	 * Best-effort HTTP-01 renewal for local SSLKit certs on cPanel hosts.
	 *
	 * @param AcmeClient           $acme     ACME client.
	 * @param CpanelInstaller      $cpanel   cPanel installer.
	 * @param array<string, mixed> $settings Settings.
	 * @return void
	 */
	private function attemptAutoRenew( AcmeClient $acme, CpanelInstaller $cpanel, array $settings ): void {
		$domain = (string) ( $settings['acme_domain'] ?? '' );
		$email  = (string) ( $settings['acme_email'] ?? '' );
		if ( $domain === '' || $email === '' ) {
			return;
		}

		$domains = array( $domain );
		if ( ! empty( $settings['acme_include_www'] ) ) {
			$domains[] = 'www.' . $domain;
		}

		try {
			$order = $acme->startOrder( $email, $domains );
			if ( ! empty( $order['httpChallenges'] ) ) {
				$placed = $acme->placeHttpChallengeFiles( $order['httpChallenges'] );
				if ( $placed['success'] ) {
					$verify = $acme->verifyOrder( 'http-01' );
					if ( ! empty( $verify['valid'] ) ) {
						$acme->finalizeOrder();
						$cpanel->installViaUapi(
							$domain,
							$acme->readCertificateFile( 'cert' ),
							$acme->readCertificateFile( 'key' ),
							$acme->readCertificateFile( 'ca' )
						);
					}
				}
			}
		} catch ( \Throwable $e ) {
			// Swallow quietly inside cron; expiry alerts notify the admin.
		}
	}
}
