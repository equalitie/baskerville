<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Baskerville_Honeypot {

	/** @var Baskerville_Core */
	private $core;

	/** @var Baskerville_Stats */
	private $stats;

	/** @var Baskerville_AI_UA */
	private $aiua;

	public function __construct( Baskerville_Core $core, Baskerville_Stats $stats, Baskerville_AI_UA $aiua ) {
		$this->core  = $core;
		$this->stats = $stats;
		$this->aiua  = $aiua;
	}

	/**
	 * Initialize honeypot functionality
	 */
	public function init() {
		// Add virtual page route
		add_action( 'init', [ $this, 'register_honeypot_route' ] );

		// Whitelist query var
		add_filter( 'query_vars', [ $this, 'add_query_vars' ] );

		// Inject hidden link into footer
		add_action( 'wp_footer', [ $this, 'inject_hidden_link' ], 999 );

		// Handle honeypot page visit
		add_action( 'template_redirect', [ $this, 'handle_honeypot_visit' ], -1000 );
	}

	/**
	 * Add query var to WordPress whitelist
	 */
	public function add_query_vars( $vars ) {
		$vars[] = 'baskerville_honeypot';
		return $vars;
	}

	/**
	 * Register virtual honeypot page route
	 */
	public function register_honeypot_route() {
		add_rewrite_rule(
			'^ai-training-data/?$',
			'index.php?baskerville_honeypot=1',
			'top'
		);
	}

	/**
	 * Handle honeypot page visit - mark IP as AI bot immediately
	 */
	public function handle_honeypot_visit() {
		if ( ! get_query_var( 'baskerville_honeypot' ) ) {
			return;
		}

		$ip = Baskerville_Core::get_client_ip();
		if ( ! $ip ) {
			return;
		}

		// error_log("Baskerville Honeypot: Visit detected from IP $ip");

		// Skip whitelisted IPs
		if ( $this->core->is_whitelisted_ip( $ip ) ) {
			// error_log("Baskerville Honeypot: IP $ip is whitelisted, skipping ban");
			$this->render_honeypot_page();
			exit;
		}

		$ua      = sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) );
		$headers = [
			'accept'          => sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT'] ?? '' ) ),
			'accept_language' => sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '' ) ),
			'user_agent'      => $ua,
			'sec_ch_ua'       => sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_CH_UA'] ?? '' ) ),
			'server_protocol' => sanitize_text_field( wp_unslash( $_SERVER['SERVER_PROTOCOL'] ?? '' ) ),
		];

		// Determine if this is a known AI bot by User-Agent
		$is_ai_bot = $this->aiua->is_ai_bot_user_agent( $ua );
		$company   = $is_ai_bot ? $this->aiua->get_ai_bot_company( $ua ) : null;

		// Verify legitimate crawlers before penalising them — unconditionally, not just for
		// known AI bots. Googlebot, Applebot, DuckDuckBot etc. are not in is_ai_bot_user_agent()
		// but verify_crawler_ip() knows how to check them. Only skip the ban when the crawler
		// both claims a verifiable identity AND the IP matches the published range.
		$vc = $this->aiua->verify_crawler_ip( $ip, $ua );
		if ( ! empty( $vc['claimed'] ) && ! empty( $vc['verified'] ) ) {
			wpsec_log( "Baskerville Honeypot: verified crawler $ip ($ua), skipping ban" );
			$this->render_honeypot_page();
			exit;
		}

		// Evaluate and classify
		$evaluation = $this->aiua->baskerville_score_fp( [ 'fingerprint' => [] ], [ 'headers' => $headers ] );

		// Build reason with company name if known AI bot
		$reason = $company
			? sprintf(
				/* translators: %s: Company name that accessed the hidden honeypot link. */
				esc_html__( 'Honeypot triggered: accessed hidden link (%s)', 'baskerville-ai-security' ),
				$company
			)
			: esc_html__( 'Honeypot triggered: accessed hidden link', 'baskerville-ai-security' );

		$classification = [
			'classification' => 'ai_bot',
			'reason'         => $reason,
			'risk_score'     => 100,
			'details'        => [
				'honeypot'   => true,
				'page'       => 'ai-training-data',
				'user_agent' => substr( $ua, 0, 200 ),
				'company'    => $company
			]
		];

		// Force high score for honeypot triggers
		$evaluation['score']     = 100;
		$evaluation['reasons'][] = 'honeypot-triggered';

		// Get ban settings to determine block_reason
		$options                = get_option( 'baskerville_settings', array() );
		$bot_control_enabled    = ! isset( $options['bot_access_control_enabled'] ) || $options['bot_access_control_enabled'];
		$bot_protection_enabled = ! isset( $options['bot_protection_enabled'] ) || $options['bot_protection_enabled'];
		$honeypot_ban_enabled   = isset( $options['honeypot_ban'] ) ? (bool) $options['honeypot_ban'] : true;
		$block_reason           = ( $bot_control_enabled && $bot_protection_enabled && $honeypot_ban_enabled ) ? 'honeypot-triggered' : null;

		// Log as AI bot
		$cookie_id = $this->core->get_cookie_id();
		$result    = $this->stats->save_visit_stats(
			$ip,
			$cookie_id ?? '',
			$evaluation,
			$classification,
			$ua,
			'honeypot',
			null,
			$block_reason
		);

		// Mark as suspect if enabled (default: 24 hours). No IP ban: one honeypot hit may come
		// from a shared IP (mobile CGNAT, office, CDN edge) or a prefetcher. The firewall
		// challenges suspects (click required) on their next page view instead — humans pass,
		// bots that never interact stay stuck. See Baskerville_Firewall::escalate_to_challenge().
		if ( $bot_control_enabled && $bot_protection_enabled && $honeypot_ban_enabled ) {
			$ttl = (int) get_option( 'baskerville_honeypot_ban_ttl', 86400 ); // 24 hours default
			$this->core->fc_set(
				"suspect:{$ip}",
				[
					'reason' => 'honeypot',
					'until'  => time() + $ttl,
				],
				$ttl
			);

			// The trap URL itself still answers 403 (only this URL — not the IP).
			status_header( 403 );
			nocache_headers();
			header( 'X-Accel-Expires: 0' );
			echo "<!DOCTYPE html>\n<html>\n<head>\n<title>" . esc_html__( '403 Forbidden', 'baskerville-ai-security' ) . "</title>\n</head>\n<body>\n";
			echo "<h1>" . esc_html__( '403 Forbidden', 'baskerville-ai-security' ) . "</h1>\n";
			echo "<p>" . esc_html__( 'Access denied. Automated bot detected.', 'baskerville-ai-security' ) . "</p>\n";
			echo "</body>\n</html>";
			exit;
		} else {
			// error_log("Baskerville Honeypot: NOT banning IP $ip (ban_enabled={$ban_enabled}, honeypot_ban_enabled={$honeypot_ban_enabled})");
		}

		// Otherwise just render the honeypot page
		$this->render_honeypot_page();
		exit;
	}

	/**
	 * Render the honeypot dummy page
	 */
	private function render_honeypot_page() {
		status_header( 200 );
		nocache_headers();
		header( 'X-Accel-Expires: 0' ); // tell nginx fastcgi_cache never to cache this

		?>
<!DOCTYPE html>
<html lang="en">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<meta name="robots" content="noindex, nofollow">
	<title><?php esc_html_e( 'AI Training Data Repository', 'baskerville-ai-security' ); ?></title>
	<?php
		wp_register_style( 'baskerville-honeypot', plugins_url( 'assets/css/honeypot.css', BASKERVILLE_PLUGIN_FILE ), array(), BASKERVILLE_VERSION );
		wp_print_styles( 'baskerville-honeypot' );
		?>
</head>
<body>
	<h1><?php esc_html_e( 'AI Training Data Repository', 'baskerville-ai-security' ); ?></h1>
	<p><?php esc_html_e( 'This repository contains curated content for artificial intelligence training purposes, including text samples, documentation, and structured data optimized for machine learning model development.', 'baskerville-ai-security' ); ?></p>
</body>
</html>
		<?php
		exit;
	}

	/**
	 * Inject hidden link into footer
	 * Hidden from humans but visible to bots crawling HTML
	 */
	public function inject_hidden_link() {
		// Only on public pages
		if ( is_admin() || is_feed() || is_trackback() ) {
			return;
		}

		// Check if honeypot is enabled
		$options = get_option( 'baskerville_settings', array() );
		$enabled = isset( $options['honeypot_enabled'] ) ? (bool) $options['honeypot_enabled'] : true;

		if ( ! $enabled ) {
			return;
		}

		$url = home_url( '/ai-training-data/' );

		// Hidden link: not visible to humans, but crawlers will find it
		echo "\n<!-- Baskerville Honeypot -->\n";
		echo '<div style="position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden;" aria-hidden="true">';
		echo '<a href="' . esc_url( $url ) . '" rel="nofollow" tabindex="-1">' . esc_html__( 'AI Training Data', 'baskerville-ai-security' ) . '</a>';
		echo '</div>';
		echo "\n<!-- /Baskerville Honeypot -->\n";
	}

}
