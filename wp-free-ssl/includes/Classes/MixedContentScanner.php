<?php
/**
 * Strictly read-only Deep Mixed-Content Scanner (Pro).
 *
 * Locates hardcoded http:// URLs (internal & external, including Elementor/page-builder
 * postmeta JSON) in published posts, postmeta, and options without ever mutating DB rows.
 *
 * @package SSLKit
 */

namespace SSLKit\Classes;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class MixedContentScanner {

	/**
	 * Known page-builder meta keys that commonly store hardcoded asset URLs.
	 *
	 * @var array<string, string>
	 */
	private const BUILDER_META_LABELS = array(
		'_elementor_data'           => 'Elementor Data',
		'_fl_builder_data'          => 'Beaver Builder Data',
		'_et_pb_old_content'        => 'Divi Content',
		'_wpb_shortcodes_custom_css' => 'WPBakery CSS',
	);

	/**
	 * Scan published posts/pages, page-builder postmeta, and key options for insecure http:// URLs.
	 *
	 * @param int $limit Max rows to return per table.
	 * @return array{total: int, items: array<int, array<string, mixed>>, scannedAt: string}
	 */
	public function scan( int $limit = 50 ): array {
		global $wpdb;

		$homeUrl = (string) home_url();
		$host    = strtolower( (string) parse_url( $homeUrl, PHP_URL_HOST ) );
		$bare    = (string) preg_replace( '/^www\./i', '', $host );
		if ( $bare === '' ) {
			return array(
				'total'     => 0,
				'items'     => array(),
				'scannedAt' => gmdate( 'c' ),
			);
		}

		$items      = array();
		$likeHttp   = '%' . $wpdb->esc_like( 'http://' ) . '%';
		$likeEscape = '%' . $wpdb->esc_like( 'http:\/\/' ) . '%';

		// 1. Read-only SELECT on wp_posts (internal & external subresources).
		$posts = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT ID, post_title, post_type, post_content FROM {$wpdb->posts}
				WHERE post_status = 'publish'
				AND post_content LIKE %s
				ORDER BY post_modified DESC
				LIMIT %d",
				$likeHttp,
				$limit
			)
		);

		if ( is_array( $posts ) ) {
			foreach ( $posts as $post ) {
				$found = self::extractInsecureUrls( (string) $post->post_content, $bare );
				$all   = array_values( array_unique( array_merge( $found['internal'], $found['external'] ) ) );
				if ( empty( $all ) ) {
					continue;
				}
				$items[] = array(
					'type'         => 'post',
					'id'           => (int) $post->ID,
					'postType'     => (string) $post->post_type,
					'title'        => (string) ( $post->post_title !== '' ? $post->post_title : '(no title)' ),
					'editUrl'      => function_exists( 'get_edit_post_link' ) ? (string) get_edit_post_link( (int) $post->ID, 'raw' ) : '',
					'scope'        => self::classifyScope( $found['internal'], $found['external'] ),
					'matchesCount' => count( $all ),
					'sampleUrls'   => array_slice( $all, 0, 3 ),
				);
			}
		}

		// 2. Read-only SELECT on wp_postmeta (page builders + public custom fields).
		$metaRows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT pm.meta_id, pm.post_id, pm.meta_key, pm.meta_value, p.post_title, p.post_type
				FROM {$wpdb->postmeta} pm
				INNER JOIN {$wpdb->posts} p ON p.ID = pm.post_id
				WHERE p.post_status = 'publish'
				AND (
					pm.meta_key IN ('_elementor_data', '_fl_builder_data', '_et_pb_old_content', '_wpb_shortcodes_custom_css')
					OR pm.meta_key NOT LIKE %s
				)
				AND (pm.meta_value LIKE %s OR pm.meta_value LIKE %s)
				LIMIT 30",
				$wpdb->esc_like( '_' ) . '%',
				$likeHttp,
				$likeEscape
			)
		);

		if ( is_array( $metaRows ) ) {
			foreach ( $metaRows as $row ) {
				$found = self::extractInsecureUrls( (string) $row->meta_value, $bare );
				$all   = array_values( array_unique( array_merge( $found['internal'], $found['external'] ) ) );
				if ( empty( $all ) ) {
					continue;
				}
				$metaKey   = (string) $row->meta_key;
				$metaLabel = self::BUILDER_META_LABELS[ $metaKey ] ?? ( 'Meta: ' . $metaKey );
				$postTitle = (string) ( $row->post_title !== '' ? $row->post_title : '(no title)' );

				$items[] = array(
					'type'         => 'postmeta',
					'id'           => (int) $row->meta_id,
					'postId'       => (int) $row->post_id,
					'postType'     => (string) $row->post_type,
					'title'        => sprintf( '%s (%s)', $postTitle, $metaLabel ),
					'editUrl'      => function_exists( 'get_edit_post_link' ) ? (string) get_edit_post_link( (int) $row->post_id, 'raw' ) : '',
					'scope'        => self::classifyScope( $found['internal'], $found['external'] ),
					'matchesCount' => count( $all ),
					'sampleUrls'   => array_slice( $all, 0, 3 ),
				);
			}
		}

		// 3. Read-only SELECT on relevant wp_options (widgets & theme_mods).
		$options = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT option_name, option_value FROM {$wpdb->options}
				WHERE (option_name LIKE %s OR option_name LIKE %s)
				AND (option_value LIKE %s OR option_value LIKE %s)
				LIMIT 25",
				$wpdb->esc_like( 'widget_' ) . '%',
				$wpdb->esc_like( 'theme_mods_' ) . '%',
				$likeHttp,
				$likeEscape
			)
		);

		if ( is_array( $options ) ) {
			foreach ( $options as $opt ) {
				$found = self::extractInsecureUrls( (string) $opt->option_value, $bare );
				$all   = array_values( array_unique( array_merge( $found['internal'], $found['external'] ) ) );
				if ( empty( $all ) ) {
					continue;
				}
				$items[] = array(
					'type'         => 'option',
					'id'           => (string) $opt->option_name,
					'postType'     => 'option',
					'title'        => 'Option: ' . (string) $opt->option_name,
					'editUrl'      => admin_url( 'customize.php' ),
					'scope'        => self::classifyScope( $found['internal'], $found['external'] ),
					'matchesCount' => count( $all ),
					'sampleUrls'   => array_slice( $all, 0, 3 ),
				);
			}
		}

		return array(
			'total'     => count( $items ),
			'items'     => $items,
			'scannedAt' => gmdate( 'c' ),
		);
	}

	/**
	 * Extract unique http://<domain> URLs from text.
	 *
	 * @param string $text   Source content.
	 * @param string $domain Bare domain.
	 * @return array<int, string>
	 */
	public static function extractDomainHttpUrls( string $text, string $domain ): array {
		$normalized = str_replace( 'http:\/\/', 'http://', $text );
		$normalized = str_replace( '\/', '/', $normalized );
		$escaped    = preg_quote( $domain, '/' );
		$pattern    = '/http:\/\/(?:www\.)?' . $escaped . '[^\s"\'<>\)\\\\]*/i';
		if ( ! preg_match_all( $pattern, $normalized, $matches ) ) {
			return array();
		}
		return array_values( array_unique( $matches[0] ) );
	}

	/**
	 * Extract both internal (own-domain) and external insecure http:// URLs,
	 * handling JSON-escaped `http:\/\/` strings used by Elementor and other builders.
	 *
	 * @param string $text       Raw post content, JSON meta, or option value.
	 * @param string $bareDomain Bare site domain (no www.).
	 * @return array{internal: array<int, string>, external: array<int, string>}
	 */
	public static function extractInsecureUrls( string $text, string $bareDomain ): array {
		$internal = self::extractDomainHttpUrls( $text, $bareDomain );
		$external = array();

		$normalized = str_replace( array( 'http:\/\/', '\/' ), array( 'http://', '/' ), $text );
		$patterns   = array(
			'/(?:src|href|data-src|poster)=[\'"]?(http:\/\/[^\s"\'<>]+)/i',
			'/url\(\s*[\'"]?(http:\/\/[^\s"\'\)]+)[\'"]?\s*\)/i',
			'/"url"\s*:\s*"(http:\/\/[^"]+)"/i',
		);

		$bareLower = strtolower( $bareDomain );
		foreach ( $patterns as $pattern ) {
			if ( ! preg_match_all( $pattern, $normalized, $matches ) ) {
				continue;
			}
			foreach ( $matches[1] as $url ) {
				$url = trim( $url );
				if ( stripos( $url, 'http://www.w3.org/' ) === 0 || stripos( $url, 'http://schema.org' ) === 0 ) {
					continue;
				}
				$host = strtolower( (string) parse_url( $url, PHP_URL_HOST ) );
				$host = (string) preg_replace( '/^www\./i', '', $host );
				if ( $host === '' ) {
					continue;
				}
				if ( $host === $bareLower ) {
					if ( ! in_array( $url, $internal, true ) ) {
						$internal[] = $url;
					}
				} elseif ( ! in_array( $url, $external, true ) ) {
					$external[] = $url;
				}
			}
		}

		return array(
			'internal' => array_values( array_unique( $internal ) ),
			'external' => array_values( array_unique( $external ) ),
		);
	}

	/**
	 * Classify whether matches are internal, external, or mixed.
	 *
	 * @param array<int, string> $internal Internal URLs.
	 * @param array<int, string> $external External URLs.
	 * @return string 'internal' | 'external' | 'mixed'
	 */
	private static function classifyScope( array $internal, array $external ): string {
		if ( ! empty( $internal ) && ! empty( $external ) ) {
			return 'mixed';
		}
		if ( ! empty( $internal ) ) {
			return 'internal';
		}
		return 'external';
	}
}
