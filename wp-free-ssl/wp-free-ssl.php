<?php

/**
 * Plugin Name: SSLKit – Lightweight HTTPS, SSL Health, Security Headers & Free SSL
 * Plugin URI: https://wordpress.org/plugins/wp-free-ssl/
 * Description: Zero-bloat SSL health audit, expiry alerts, lockout-proof Force HTTPS, mixed-content fixer, safe security headers, and built-in free Let's Encrypt SSL generator (formerly WP Free SSL).
 * Author: Prasad Kirpekar
 * Author URI: https://profiles.wordpress.org/prasadkirpekar/
 * Version: 2.1.0
 * Requires at least: 5.8
 * Requires PHP: 7.4
 * Text Domain: wp-free-ssl
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 */
if ( !defined( 'ABSPATH' ) ) {
    exit;
}
define( 'SSLKIT_VERSION', '2.1.0' );
define( 'SSLKIT_DIR', plugin_dir_path( __FILE__ ) );
define( 'SSLKIT_URL', plugin_dir_url( __FILE__ ) );
// Legacy constants kept for soft backward compatibility.
if ( !defined( 'WPSSL_DIR' ) ) {
    define( 'WPSSL_DIR', SSLKIT_DIR );
}
if ( !defined( 'WPSSL_VER' ) ) {
    define( 'WPSSL_VER', SSLKIT_VERSION );
}
if ( function_exists( 'wfs_fs' ) ) {
    wfs_fs()->set_basename( false, __FILE__ );
} else {
    if ( !function_exists( 'wfs_fs' ) ) {
        /**
         * Create a helper function for easy Freemius SDK access.
         *
         * @return Freemius
         */
        function wfs_fs() {
            global $wfs_fs;
            if ( !isset( $wfs_fs ) ) {
                require_once __DIR__ . '/freemius/start.php';
                $wfs_fs = fs_dynamic_init( array(
                    'id'               => '6781',
                    'slug'             => 'wp-free-ssl',
                    'type'             => 'plugin',
                    'public_key'       => 'pk_6e40ba8ddbab7ded2dc5031aa2231',
                    'is_premium'       => false,
                    'premium_suffix'   => 'Pro',
                    'has_addons'       => false,
                    'has_paid_plans'   => true,
                    'menu'             => array(
                        'slug'    => 'wp-free-ssl.php',
                        'support' => false,
                    ),
                    'is_live'          => true,
                    'is_org_compliant' => true,
                ) );
            }
            return $wfs_fs;
        }

        wfs_fs();
        do_action( 'wfs_fs_loaded' );
    }
    require_once SSLKIT_DIR . 'includes/autoload.php';
    if ( !class_exists( 'SSLKitMain' ) ) {
        /**
         * Main plugin bootstrapper.
         */
        class SSLKitMain {
            /**
             * Boot plugin services and hooks.
             *
             * @return void
             */
            public function boot() : void {
                \SSLKit\Classes\Activator::checkMigration();
                $httpsManager = new \SSLKit\Classes\HttpsManager();
                $httpsManager->registerHooks();
                $headers = new \SSLKit\Classes\SecurityHeaders();
                $headers->registerHooks();
                $monitor = new \SSLKit\Classes\ExpiryMonitor();
                $monitor->registerHooks();
                $endpoint = new \SSLKit\Classes\HealthEndpoint();
                $endpoint->registerHooks();
                $siteHealth = new \SSLKit\Classes\SiteHealth();
                $siteHealth->registerHooks();
                $ajax = new \SSLKit\Classes\AjaxController();
                $ajax->registerAjax();
                if ( defined( 'WP_CLI' ) && WP_CLI ) {
                    \WP_CLI::add_command( 'sslkit', '\\SSLKit\\Classes\\CliCommand' );
                }
                $this->registerAdminMenu();
            }

            /**
             * Register SSLKit top-level admin menu.
             *
             * @return void
             */
            private function registerAdminMenu() : void {
                add_action( 'admin_menu', function () : void {
                    if ( !current_user_can( 'manage_options' ) ) {
                        return;
                    }
                    add_menu_page(
                        'SSLKit',
                        'SSLKit',
                        'manage_options',
                        basename( __FILE__ ),
                        array($this, 'renderAdminPage'),
                        'dashicons-lock',
                        81
                    );
                } );
            }

            /**
             * Render SPA mount point and localize config.
             *
             * @return void
             */
            public function renderAdminPage() : void {
                $assets = new \SSLKit\Classes\LoadAssets();
                $assets->enqueueAssets();
                $fs = ( function_exists( 'wfs_fs' ) ? wfs_fs() : null );
                $isFree = true;
                if ( function_exists( 'wfs_fs' ) ) {
                }
                $config = array(
                    'assets_url'     => SSLKIT_URL . 'assets/',
                    'ajaxurl'        => admin_url( 'admin-ajax.php' ),
                    'nonce'          => wp_create_nonce( \SSLKit\Classes\AjaxController::NONCE_ACTION ),
                    'plugin_version' => SSLKIT_VERSION,
                    'site_url'       => home_url(),
                    'is_pro'         => \SSLKit\Classes\OptionsManager::isPro(),
                    'is_free'        => $isFree,
                    'upgrade_url'    => ( $fs ? $fs->get_upgrade_url() : '' ),
                    'account_url'    => ( $fs ? $fs->get_account_url() : '' ),
                    'review_url'     => 'https://wordpress.org/support/plugin/wp-free-ssl/reviews/#new-post',
                    'cross_promo'    => \SSLKit\Classes\CrossPromo::getClientConfig(),
                );
                wp_localize_script( 'sslkit-script-boot', 'SSLKitAdmin', $config );
                echo '<div id="sslkit-app" class="sslkit-admin-page"></div>';
            }

        }

    }
    register_activation_hook( __FILE__, array('\\SSLKit\\Classes\\Activator', 'activate') );
    register_deactivation_hook( __FILE__, array('\\SSLKit\\Classes\\Activator', 'deactivate') );
    ( new SSLKitMain() )->boot();
}