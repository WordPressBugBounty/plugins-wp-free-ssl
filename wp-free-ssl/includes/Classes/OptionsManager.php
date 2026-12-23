<?php

/**
 * Typed settings storage, defaults, and sanitization for SSLKit.
 *
 * @package SSLKit
 */
namespace SSLKit\Classes;

if ( !defined( 'ABSPATH' ) ) {
    exit;
}
class OptionsManager {
    public const OPTION_KEY = 'sslkit_settings';

    public const KEYS_DIR_OPTION = 'sslkit_keys_dir_name';

    public const DB_VERSION_OPTION = 'sslkit_db_version';

    public const LAST_AUDIT_TRANSIENT = 'sslkit_last_audit';

    public const LAST_ALERT_OPTION = 'sslkit_last_alert_sent';

    /**
     * Default settings schema.
     *
     * @return array<string, mixed>
     */
    public static function defaults() : array {
        $adminEmail = ( function_exists( 'get_option' ) ? (string) get_option( 'admin_email', '' ) : '' );
        $homeUrl = ( function_exists( 'home_url' ) ? (string) home_url() : '' );
        $host = ( $homeUrl ? (string) parse_url( $homeUrl, PHP_URL_HOST ) : '' );
        $domain = (string) preg_replace( '/^www\\./i', '', $host );
        return array(
            'force_https'               => false,
            'redirect_method'           => 'php',
            'normalize_proxy_https'     => true,
            'update_site_urls'          => false,
            'write_htaccess_rules'      => false,
            'mixed_content_fixer'       => false,
            'mixed_content_admin'       => false,
            'hsts_enabled'              => false,
            'hsts_max_age'              => 31536000,
            'hsts_include_subdomains'   => false,
            'hsts_preload'              => false,
            'header_upgrade_insecure'   => false,
            'header_nosniff'            => false,
            'header_x_frame'            => 'off',
            'header_referrer_policy'    => 'off',
            'header_permissions_policy' => false,
            'header_permissions_preset' => 'standard',
            'header_coop'               => 'off',
            'header_corp'               => 'off',
            'secure_auth_cookies'       => false,
            'expiry_alerts_enabled'     => true,
            'expiry_alert_email'        => $adminEmail,
            'expiry_alert_webhook'      => '',
            'expiry_alert_days'         => array(
                30,
                14,
                7,
                3
            ),
            'auto_renew_enabled'        => false,
            'wildcard_enabled'          => false,
            'health_endpoint_enabled'   => false,
            'health_endpoint_token'     => '',
            'acme_domain'               => $domain,
            'acme_email'                => $adminEmail,
            'acme_include_www'          => true,
            'acme_staging'              => false,
        );
    }

    /**
     * Retrieve merged settings array.
     *
     * @return array<string, mixed>
     */
    public static function getAll() : array {
        $saved = get_option( self::OPTION_KEY, array() );
        if ( !is_array( $saved ) ) {
            $saved = array();
        }
        return array_merge( self::defaults(), $saved );
    }

    /**
     * Retrieve a single setting value.
     *
     * @param string $key     Setting key.
     * @param mixed  $default Optional fallback override.
     * @return mixed
     */
    public static function get( string $key, $default = null ) {
        $all = self::getAll();
        if ( array_key_exists( $key, $all ) ) {
            return $all[$key];
        }
        return $default;
    }

    /**
     * Sanitize and persist settings.
     *
     * @param array<string, mixed> $input Raw settings input.
     * @return array<string, mixed> Saved sanitized settings.
     */
    public static function save( array $input ) : array {
        $current = self::getAll();
        $sanitized = self::sanitize( array_merge( $current, $input ) );
        update_option( self::OPTION_KEY, $sanitized );
        return $sanitized;
    }

    /**
     * Sanitize settings against strict types and whitelists.
     *
     * @param array<string, mixed> $input Raw settings.
     * @return array<string, mixed>
     */
    public static function sanitize( array $input ) : array {
        $defaults = self::defaults();
        $out = array();
        $boolKeys = array(
            'force_https',
            'normalize_proxy_https',
            'update_site_urls',
            'write_htaccess_rules',
            'mixed_content_fixer',
            'mixed_content_admin',
            'hsts_enabled',
            'hsts_include_subdomains',
            'hsts_preload',
            'header_upgrade_insecure',
            'header_nosniff',
            'header_permissions_policy',
            'secure_auth_cookies',
            'expiry_alerts_enabled',
            'auto_renew_enabled',
            'wildcard_enabled',
            'health_endpoint_enabled',
            'acme_include_www',
            'acme_staging'
        );
        foreach ( $boolKeys as $key ) {
            $out[$key] = ( isset( $input[$key] ) ? self::toBool( $input[$key] ) : (bool) $defaults[$key] );
        }
        $redirectMethod = ( isset( $input['redirect_method'] ) ? (string) $input['redirect_method'] : (string) $defaults['redirect_method'] );
        $out['redirect_method'] = ( in_array( $redirectMethod, array('php', 'htaccess'), true ) ? $redirectMethod : 'php' );
        $maxAge = ( isset( $input['hsts_max_age'] ) ? (int) $input['hsts_max_age'] : (int) $defaults['hsts_max_age'] );
        $allowedMaxAges = array(
            300,
            86400,
            604800,
            2592000,
            15768000,
            31536000,
            63072000
        );
        $out['hsts_max_age'] = ( in_array( $maxAge, $allowedMaxAges, true ) ? $maxAge : 31536000 );
        $xFrame = ( isset( $input['header_x_frame'] ) ? (string) $input['header_x_frame'] : 'off' );
        $out['header_x_frame'] = ( in_array( $xFrame, array('off', 'SAMEORIGIN', 'DENY'), true ) ? $xFrame : 'off' );
        $referrer = ( isset( $input['header_referrer_policy'] ) ? (string) $input['header_referrer_policy'] : 'off' );
        $out['header_referrer_policy'] = ( in_array( $referrer, array('off', 'strict-origin-when-cross-origin', 'no-referrer'), true ) ? $referrer : 'off' );
        $permPreset = ( isset( $input['header_permissions_preset'] ) ? (string) $input['header_permissions_preset'] : 'standard' );
        $out['header_permissions_preset'] = ( in_array( $permPreset, array('standard', 'strict', 'minimal'), true ) ? $permPreset : 'standard' );
        $coop = ( isset( $input['header_coop'] ) ? (string) $input['header_coop'] : 'off' );
        $out['header_coop'] = ( in_array( $coop, array('off', 'same-origin-allow-popups', 'same-origin'), true ) ? $coop : 'off' );
        $corp = ( isset( $input['header_corp'] ) ? (string) $input['header_corp'] : 'off' );
        $out['header_corp'] = ( in_array( $corp, array(
            'off',
            'same-origin',
            'same-site',
            'cross-origin'
        ), true ) ? $corp : 'off' );
        $out['expiry_alert_email'] = ( isset( $input['expiry_alert_email'] ) ? self::sanitizeEmail( (string) $input['expiry_alert_email'] ) : (string) $defaults['expiry_alert_email'] );
        $out['expiry_alert_webhook'] = ( isset( $input['expiry_alert_webhook'] ) ? self::sanitizeUrl( (string) $input['expiry_alert_webhook'] ) : '' );
        $allowedDays = array(
            30,
            14,
            7,
            3,
            1
        );
        $rawDays = ( isset( $input['expiry_alert_days'] ) && is_array( $input['expiry_alert_days'] ) ? $input['expiry_alert_days'] : $defaults['expiry_alert_days'] );
        $cleanDays = array();
        foreach ( $rawDays as $day ) {
            $dayInt = (int) $day;
            if ( in_array( $dayInt, $allowedDays, true ) && !in_array( $dayInt, $cleanDays, true ) ) {
                $cleanDays[] = $dayInt;
            }
        }
        rsort( $cleanDays );
        $out['expiry_alert_days'] = $cleanDays;
        $rawToken = ( isset( $input['health_endpoint_token'] ) ? (string) $input['health_endpoint_token'] : '' );
        $out['health_endpoint_token'] = preg_replace( '/[^a-f0-9]/i', '', substr( $rawToken, 0, 64 ) ) ?? '';
        $rawDomain = ( isset( $input['acme_domain'] ) ? strtolower( trim( (string) $input['acme_domain'] ) ) : (string) $defaults['acme_domain'] );
        $rawDomain = (string) preg_replace( '#^https?://#i', '', $rawDomain );
        $rawDomain = (string) preg_replace( '#/.*$#', '', $rawDomain );
        $rawDomain = (string) preg_replace( '/^www\\./i', '', $rawDomain );
        $out['acme_domain'] = ( self::isValidDomain( $rawDomain ) ? $rawDomain : '' );
        $out['acme_email'] = ( isset( $input['acme_email'] ) ? self::sanitizeEmail( (string) $input['acme_email'] ) : (string) $defaults['acme_email'] );
        return $out;
    }

    /**
     * Check whether Pro features are active.
     *
     * @return bool
     */
    public static function isPro() : bool {
        if ( function_exists( 'wfs_fs' ) ) {
        }
        return false;
    }

    /**
     * Validate a bare domain name strictly.
     *
     * @param string $domain Domain name.
     * @return bool
     */
    public static function isValidDomain( string $domain ) : bool {
        if ( $domain === '' || strlen( $domain ) > 253 ) {
            return false;
        }
        return (bool) preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$/i', $domain );
    }

    /**
     * Generate a cryptographically random 32-char hex token.
     *
     * @return string
     */
    public static function generateToken() : string {
        try {
            return bin2hex( random_bytes( 16 ) );
        } catch ( \Exception $e ) {
            return md5( uniqid( (string) wp_rand(), true ) );
        }
    }

    /**
     * Resolve protected key storage directory path.
     *
     * @return string
     */
    public static function getKeysDir() : string {
        $uploads = ( function_exists( 'wp_upload_dir' ) ? wp_upload_dir() : array(
            'basedir' => sys_get_temp_dir(),
        ) );
        $base = ( isset( $uploads['basedir'] ) ? rtrim( (string) $uploads['basedir'], '/\\' ) : sys_get_temp_dir() );
        $dirName = ( function_exists( 'get_option' ) ? (string) get_option( self::KEYS_DIR_OPTION, '' ) : '' );
        if ( $dirName === '' || !preg_match( '/^sslkit-keys-[a-f0-9]{12}$/', $dirName ) ) {
            $dirName = 'sslkit-keys-' . substr( self::generateToken(), 0, 12 );
            if ( function_exists( 'update_option' ) ) {
                update_option( self::KEYS_DIR_OPTION, $dirName );
            }
        }
        return $base . DIRECTORY_SEPARATOR . $dirName;
    }

    /**
     * Coerce mixed truthy values to bool.
     *
     * @param mixed $val Input value.
     * @return bool
     */
    private static function toBool( $val ) : bool {
        if ( is_bool( $val ) ) {
            return $val;
        }
        if ( is_string( $val ) ) {
            return in_array( strtolower( $val ), array(
                '1',
                'true',
                'yes',
                'on'
            ), true );
        }
        return (bool) $val;
    }

    /**
     * Sanitize email using WP helper when available.
     *
     * @param string $email Email string.
     * @return string
     */
    private static function sanitizeEmail( string $email ) : string {
        $email = trim( $email );
        if ( function_exists( 'sanitize_email' ) ) {
            return (string) sanitize_email( $email );
        }
        $filtered = filter_var( $email, FILTER_SANITIZE_EMAIL );
        return ( is_string( $filtered ) ? $filtered : '' );
    }

    /**
     * Sanitize URL restricting to http/https schemes.
     *
     * @param string $url URL string.
     * @return string
     */
    private static function sanitizeUrl( string $url ) : string {
        $url = trim( $url );
        if ( $url === '' ) {
            return '';
        }
        if ( function_exists( 'esc_url_raw' ) ) {
            $clean = (string) esc_url_raw( $url, array('https', 'http') );
        } else {
            $clean = ( filter_var( $url, FILTER_SANITIZE_URL ) ?: '' );
        }
        $scheme = parse_url( $clean, PHP_URL_SCHEME );
        if ( !in_array( strtolower( (string) $scheme ), array('http', 'https'), true ) ) {
            return '';
        }
        return $clean;
    }

}
