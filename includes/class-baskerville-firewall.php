<?php

class Baskerville_Firewall
{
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

	/* ===== Ban cache (no DB) ===== */
	private function get_ban( string $ip ): ?array {
		$v = $this->core->fc_get( "ban:{$ip}" );
		return is_array( $v ) ? $v : null;
	}

	private function set_ban( string $ip, string $reason, int $ttl, array $meta = [] ): void {
		$payload = array_merge(
			[
				'reason' => $reason,
				'until'  => time() + $ttl
			],
			$meta
		);
		$this->core->fc_set( "ban:{$ip}", $payload, $ttl );
	}

	/* ===== One-shot DB logging gate for blocks ===== */
	private function blocklog_once( string $ip, string $reason, array $evaluation, array $classification, string $ua, int $gate_ttl = 600 ): void {
		$sig = md5( $reason );
		$k   = "blocklog:{$ip}:{$sig}";
		if ($this->core->fc_get( $k )) return; // already logged recently
		$this->core->fc_set( $k, 1, $gate_ttl );
		// Also claim the shared AI-log gate so botvisit_once won't duplicate this entry
		$cls = $classification['classification'] ?? '';
		if ( in_array( $cls, [ 'ai_bot', 'verified_ai_bot', 'ai_bot_unverified' ], true ) ) {
			$this->core->fc_set( "ailog:{$ip}", 1, $gate_ttl );
		}
		$this->insert_block_row( $ip, $evaluation, $classification, $ua, $reason );
	}

	/* ===== One-shot DB logging gate for allowed AI bot visits ===== */
	private function botvisit_once( string $ip, array $classification, string $ua, int $gate_ttl = 3600 ): void {
		$cls = $classification['classification'] ?? '';
		$k   = "ailog:{$ip}"; // shared gate with blocklog to prevent duplicates
		if ($this->core->fc_get( $k )) return; // already logged recently
		$this->core->fc_set( $k, 1, $gate_ttl );
		$this->insert_ai_bot_visit_row( $ip, $classification, $ua );
	}

	/**
	 * Insert an AI bot visit row (not a block) for analytics.
	 *
	 * @phpcs:disable WordPress.DB.DirectDatabaseQuery
	 */
	private function insert_ai_bot_visit_row( string $ip, array $classification, string $ua ): void {
		global $wpdb;
		$table     = $wpdb->prefix . 'baskerville_stats';
		$cookie_id = $this->core->get_cookie_id() ?: '';
		$visit_key = $this->stats->make_visit_key( $ip, $cookie_id );
		$country   = $this->core->get_country_by_ip( $ip );

		$wpdb->insert(
			$table,
			[
				'visit_key'             => $visit_key,
				'ip'                    => $ip,
				'country_code'          => $country,
				'baskerville_id'        => $cookie_id,
				'timestamp_utc'         => current_time( 'mysql', true ),
				'score'                 => -1, // -1 = no score available (detected by IP/CIDR, no browser fingerprint)
				'classification'        => (string) ( $classification['classification'] ?? 'ai_bot' ),
				'user_agent'            => $ua,
				'evaluation_json'       => '{}',
				'score_reasons'         => '',
				'classification_reason' => (string) ( $classification['reason'] ?? '' ),
				'block_reason'          => '',
				'event_type'            => 'ai_bot',
				'had_fp'                => 0,
			],
			[ '%s','%s','%s','%s','%s','%d','%s','%s','%s','%s','%s','%s','%s','%d' ]
		);
	}
	// @phpcs:enable WordPress.DB.DirectDatabaseQuery

	/**
	 * Insert block event row into database.
	 *
	 * Direct database queries are required for real-time firewall blocking.
	 * Caching is not applicable as blocks must be logged immediately.
	 *
	 * @param string $ip IP address being blocked.
	 * @param array  $evaluation Evaluation data.
	 * @param array  $classification Classification data.
	 * @param string $ua User agent string.
	 * @param string $reason Block reason.
	 * @return void
	 *
	 * @phpcs:disable WordPress.DB.DirectDatabaseQuery
	 */
	private function insert_block_row( string $ip, array $evaluation, array $classification, string $ua, string $reason ): void {
		global $wpdb;
		$table     = $wpdb->prefix . 'baskerville_stats';
		$cookie_id = $this->core->get_cookie_id() ?: '';
		$visit_key = $this->stats->make_visit_key( $ip, $cookie_id );

		// Get country code for GeoIP analytics
		$country_code = $this->core->get_country_by_ip( $ip );

		$ok = $wpdb->insert(
			$table,
			[
				'visit_key'             => $visit_key,
				'ip'                    => $ip,
				'country_code'          => $country_code,
				'baskerville_id'        => $cookie_id,
				'timestamp_utc'         => current_time( 'mysql', true ),
				'score'                 => (int) ( $evaluation['score'] ?? 0 ),
				'classification'        => (string) ( $classification['classification'] ?? 'unknown' ),
				'user_agent'            => $ua,
				'evaluation_json'       => wp_json_encode( $evaluation ),
				'score_reasons'         => implode( '; ', $evaluation['reasons'] ?? [] ),
				'classification_reason' => (string) ( $classification['reason'] ?? '' ),
				'block_reason'          => mb_substr( $reason, 0, 120 ),
				'event_type'            => 'block',
				'had_fp'                => 0,
			],
			[ '%s','%s','%s','%s','%s','%d','%s','%s','%s','%s','%s','%s','%s','%d' ]
		);

		if ( $ok === false ) {
			// error_log('Baskerville: insert_block_row failed - ' . $wpdb->last_error);
		}
	}
	// @phpcs:enable WordPress.DB.DirectDatabaseQuery

	/* ===== send 403 and stop ===== */
	private function send_403_and_exit( array $meta ): void {
		// Check if bot protection is enabled in settings (default: true)
		$options     = get_option( 'baskerville_settings', array() );
		$ban_enabled = ! isset( $options['bot_protection_enabled'] ) || $options['bot_protection_enabled'];

		if ( ! $ban_enabled ) {
			// If bans are disabled, just return and allow the request to continue
			return;
		}

		if ( ! headers_sent() ) {
			status_header( 403 );
			nocache_headers();
			header( 'X-Accel-Expires: 0' );
			header( 'Content-Type: text/plain; charset=UTF-8' );
			if ( ! empty( $meta['reason'] )) header( 'X-Baskerville-Reason: ' . $meta['reason'] );
			if (isset( $meta['score'] ))   header( 'X-Baskerville-Score: ' . (int) $meta['score'] );
			if ( ! empty( $meta['cls'] ))    header( 'X-Baskerville-Class: ' . $meta['cls'] );
			if ( ! empty( $meta['until'] ) ) {
				$until = (int) $meta['until'];
				header( 'X-Baskerville-Until: ' . gmdate( 'c', $until ) );
				$retry = max( 1, $until - time() );
				header( 'Retry-After: ' . $retry );
			}
		}

		// Show specific message based on ban reason (no translations - runs before init)
		$reason = $meta['reason'] ?? '';
		if ( strpos( $reason, 'no-cookie-burst' ) === 0 ) {
			esc_html_e( 'Forbidden - Too many requests without session cookie', 'baskerville-ai-security' );
		} elseif ( strpos( $reason, 'nojs-burst' ) === 0 ) {
			esc_html_e( 'Forbidden - Too many requests without JavaScript', 'baskerville-ai-security' );
		} elseif ( strpos( $reason, 'nonbrowser-ua-burst' ) === 0 ) {
			esc_html_e( 'Forbidden - Non-browser client rate limit exceeded', 'baskerville-ai-security' );
		} elseif ( strpos( $reason, 'ai-bot' ) === 0 ) {
			esc_html_e( 'Forbidden - AI bot detected', 'baskerville-ai-security' );
		} elseif ( strpos( $reason, 'cached-ban' ) === 0 ) {
			esc_html_e( 'Forbidden - IP temporarily banned', 'baskerville-ai-security' );
		} else {
			esc_html_e( 'Forbidden - Bot detected', 'baskerville-ai-security' );
		}
		echo "\n";
		exit;
	}

	/* ===== send 403 for GeoIP blocking - always blocks regardless of ban_bots_403 setting ===== */
	private function send_403_geo_and_exit( array $meta ): void {
		if ( ! headers_sent() ) {
			status_header( 403 );
			nocache_headers();
			header( 'X-Accel-Expires: 0' );
			header( 'Content-Type: text/plain; charset=UTF-8' );
			if ( ! empty( $meta['reason'] )) header( 'X-Baskerville-Reason: ' . $meta['reason'] );
			if (isset( $meta['score'] ))   header( 'X-Baskerville-Score: ' . (int) $meta['score'] );
			if ( ! empty( $meta['cls'] ))    header( 'X-Baskerville-Class: ' . $meta['cls'] );
			if ( ! empty( $meta['until'] ) ) {
				$until = (int) $meta['until'];
				header( 'X-Baskerville-Until: ' . gmdate( 'c', $until ) );
				$retry = max( 1, $until - time() );
				header( 'Retry-After: ' . $retry );
			}
		}
		esc_html_e( 'Forbidden - Access from this country is restricted', 'baskerville-ai-security' );
		echo "\n";
		exit;
	}

	/* ===== send 429 (per-request rate limit, no IP ban) and stop ===== */
	private function send_429_and_exit( array $meta, int $retry_after ): void {
		$options     = get_option( 'baskerville_settings', array() );
		$ban_enabled = ! isset( $options['bot_protection_enabled'] ) || $options['bot_protection_enabled'];
		if ( ! $ban_enabled ) {
			return;
		}

		if ( ! headers_sent() ) {
			status_header( 429 );
			nocache_headers();
			header( 'X-Accel-Expires: 0' );
			header( 'Content-Type: text/plain; charset=UTF-8' );
			header( 'Retry-After: ' . max( 1, $retry_after ) );
			if ( ! empty( $meta['reason'] )) header( 'X-Baskerville-Reason: ' . $meta['reason'] );
			if (isset( $meta['score'] ))   header( 'X-Baskerville-Score: ' . (int) $meta['score'] );
			if ( ! empty( $meta['cls'] ))    header( 'X-Baskerville-Class: ' . $meta['cls'] );
		}
		esc_html_e( 'Too many requests - please slow down and try again shortly', 'baskerville-ai-security' );
		echo "\n";
		exit;
	}

	/* ===== Escalation ladder: challenge first, IP ban only as a last resort =====
	 *
	 * A false-positive IP ban is the worst outcome for a site owner: nobody notices the
	 * protection, everybody notices the block — and one IP is often many people (mobile
	 * CGNAT, offices, CDN edges). So suspicious visitors are challenged; a ban happens only
	 * when an IP keeps getting challenged and never solves (a real flood).
	 */

	/**
	 * The request looks proxied but no trusted CDN is configured: the IP we see is
	 * probably a shared proxy/CDN edge — never ban it.
	 */
	private function proxy_ip_suspected(): bool {
		$proxied = ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] )
			|| ! empty( $_SERVER['HTTP_X_REAL_IP'] )
			|| ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] )
			|| ! empty( $_SERVER['HTTP_X_TRUE_IP'] )
			|| ! empty( $_SERVER['HTTP_X_DEFLECT_COUNTRY_CODE'] );
		if ( ! $proxied ) {
			return false;
		}
		$options = get_option( 'baskerville_settings', array() );
		return empty( $options['trust_cf_ipcountry'] ) && empty( $options['trust_deflect_country'] );
	}

	/**
	 * Send a suspicious visitor to the CAPTCHA challenge instead of banning it.
	 *
	 * Returns true  — visitor already holds a valid pass (caller lets it through).
	 * Returns false — no challenge provider available (caller falls back to a
	 *                 per-request 403/429; still no IP ban).
	 * Otherwise redirects to the challenge and does not return.
	 *
	 * Last resort: more than N challenge redirects per minute for one IP without ever
	 * solving = flood → short IP ban (skipped when the IP may be a shared proxy).
	 */
	private function escalate_to_challenge( string $ip, string $reason, array $evaluation, array $classification, string $ua ): bool {
		$challenge = $GLOBALS['baskerville_turnstile'] ?? null;
		if ( ! $challenge || ! $challenge->is_enabled() ) {
			return false;
		}
		if ( $challenge->has_valid_pass() ) {
			return true;
		}

		$window = 60;
		$limit  = max( 5, (int) get_option( 'baskerville_challenge_flood_threshold', 30 ) );
		$served = $this->core->fc_inc_in_window( "chal_served:{$ip}", $window );
		if ( $served > $limit && ! $this->proxy_ip_suspected() ) {
			$ban_reason = "challenge-flood>{$limit}/{$window}s:{$reason}";
			$ttl        = (int) get_option( 'baskerville_ban_ttl_sec', 600 );
			$this->set_ban(
				$ip,
				$ban_reason,
				$ttl,
				[
					'score' => (int) ( $evaluation['score'] ?? 0 ),
					'cls'   => (string) ( $classification['classification'] ?? 'bot' ),
				]
			);
			$this->blocklog_once( $ip, $ban_reason, $evaluation, $classification, $ua );
			$this->send_403_and_exit(
				[
					'reason' => $ban_reason,
					'score'  => $evaluation['score'] ?? null,
					'cls'    => $classification['classification'] ?? null,
					'until'  => time() + $ttl,
				]
			);
		}

		// Escalated visitors must click the widget (Altcha): bots that never interact
		// with the page stay stuck on the challenge.
		$this->core->fc_set( "chal_click:{$ip}", 1, 86400 );

		if ( defined( 'BASKERVILLE_DEBUG' ) && BASKERVILLE_DEBUG ) {
			wpsec_log( "[escalate] {$ip} → challenge ({$reason})" );
		}
		$challenge->redirect_to_challenge();
		exit; // both providers exit; defensive
	}

	/**
	 * Burst response: browser-like clients get the challenge; everything else (or when no
	 * challenge provider is available) gets a per-request 429. Never a direct IP ban.
	 * Returns only if the visitor holds a valid challenge pass.
	 */
	private function challenge_or_rate_limit( string $ip, string $reason, array $evaluation, array $classification, string $ua, bool $browser_like, int $retry_after ): void {
		if ( $browser_like && $this->escalate_to_challenge( $ip, $reason, $evaluation, $classification, $ua ) ) {
			return; // holds a valid pass
		}
		$this->blocklog_once( $ip, $reason, $evaluation, $classification, $ua );
		$this->send_429_and_exit(
			[
				'reason' => $reason,
				'score'  => $evaluation['score'] ?? null,
				'cls'    => $classification['classification'] ?? null,
			],
			$retry_after
		);
	}

	public function pre_db_firewall(): void {
		$ip = Baskerville_Core::get_client_ip(); // already normalized (::ffff: → IPv4)

		if ($ip === '') return;

		// Get options once
		$options = get_option( 'baskerville_settings', array() );

		// Two-layer protection mode switches
		// Layer 1: Bot & Access Control — identity-based (AI bots, GeoIP, cloud blocks)
		// Layer 2: DDoS Protection — pattern-based (burst detection, scoring, CAPTCHA challenge)
		// Legacy: master_protection_enabled → both layers on/off (migrated in maybe_upgrade_schema)
		$bot_control_enabled = ! isset( $options['bot_access_control_enabled'] ) || $options['bot_access_control_enabled'];
		$ddos_enabled        = ! isset( $options['ddos_protection_enabled'] ) || $options['ddos_protection_enabled'];

		// If both layers are off, skip all processing
		if ( ! $bot_control_enabled && ! $ddos_enabled ) {
			return;
		}

		// IP whitelist — allow through
		if ( $this->core->is_whitelisted_ip( $ip ) ) {
			return;
		}

		// Cloud AI blocks — identity-based, under Bot & Access Control layer.
		// Only enforced when the operator has explicitly opted in via Settings → Cloud.
		if ( $bot_control_enabled ) {
			$options_s    = get_option( 'baskerville_settings', [] );
			$cloud_blocks = ( ! isset( $options_s['cloud_remote_blocks'] ) || $options_s['cloud_remote_blocks'] ) ? get_transient( 'baskerville_cloud_blocks' ) : false;
			if ( ! empty( $cloud_blocks ) ) {
				$ua      = sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) );
				$country = null;
				$now     = time();
				foreach ( $cloud_blocks as $block ) {
					if ($block['expires'] <= $now) continue;
					$target = $block['target'];
					switch ( $block['type'] ) {
						case 'block_country':
							if ($country === null) $country = $this->core->get_country_by_ip( $ip );
							if ( $country && strtoupper( $country ) === $target ) {
								$this->send_403_geo_and_exit(
									[
										'reason' => 'cloud:block_country:' . $target,
										'cls'    => 'cloud-block'
									]
								);
							}
							break;
						case 'block_useragent':
							if ( $ua && stripos( $ua, $target ) !== false ) {
								$this->send_403_and_exit(
									[
										'reason' => 'cloud:block_useragent:' . $target,
										'cls'    => 'cloud-block',
										'score'  => 100
									]
								);
							}
							break;
						// block_asn: stored but not yet enforced (no ASN lookup in firewall path)
					}
				}
			}
		}

		// Check if this is WordPress admin area or login page - always allow
		$request_uri   = sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ) );
		$is_admin_area = ( strpos( $request_uri, '/wp-admin/' ) !== false ||
						strpos( $request_uri, '/wp-login.php' ) !== false ||
						is_admin() );

		if ( $is_admin_area ) {
			return;
		}

		// Reject already-banned IPs before the turnstile bypass check.
		// Without this, a banned IP can flood /?baskerville_verify=1&r=RAND: each request
		// bypasses the firewall AND misses the nginx page cache (query string ≠ ""),
		// forcing a full WP bootstrap every time — a trivial FPM pool saturation attack.
		// verified_bot bans are exempt so Googlebot/Bingbot are never blocked here.
		$ban = $this->get_ban( $ip );
		if ( $ban && ( $ban['reason'] ?? '' ) === 'honeypot' ) {
			// Legacy: honeypot used to ban for 24h. It now only marks the IP as a suspect
			// (challenged below) — convert bans issued by older versions.
			$left = max( 60, (int) ( $ban['until'] ?? 0 ) - time() );
			$this->core->fc_delete( "ban:{$ip}" );
			$this->core->fc_set(
				"suspect:{$ip}",
				[
					'reason' => 'honeypot',
					'until'  => time() + $left
				],
				$left
			);
			$ban = null;
		}
		if ( $ban ) {
			// Exception: the ALTCHA widget challenge JSON (used by the wp-login/register
			// form CAPTCHA). wp-login.php itself bypasses the firewall above, but the widget
			// fetches its challenge from /?baskerville_altcha_challenge=1 — if that 403s the
			// widget shows "Verification failed" and a banned admin can never log in.
			// Rate-limited per IP so it can't be used for the FPM-saturation flood described above.
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$is_altcha_json = filter_has_var( INPUT_GET, 'baskerville_altcha_challenge' )
				|| preg_match( '~^/baskerville-altcha-challenge/?$~', (string) ( wp_parse_url( $request_uri, PHP_URL_PATH ) ?? '' ) );
			if ( $is_altcha_json && $this->core->fc_inc_in_window( "altcha_json_banned:{$ip}", 60 ) <= 20 ) {
				return;
			}

			if ( ( $ban['cls'] ?? '' ) !== 'verified_bot' ) {
				$this->send_403_and_exit(
					[
						'reason' => 'cached-ban:' . ( $ban['reason'] ?? '' ),
						'score'  => $ban['score'] ?? 100,
						'cls'    => $ban['cls'] ?? 'banned',
						'until'  => $ban['until'] ?? 0,
					]
				);
			}
		}

		// Skip firewall for Turnstile challenge/verify pages to prevent redirect loops
		// Support both rewrite rules (/baskerville-challenge/) and query params (?baskerville_challenge=1)
		// Use path-only for path checks to prevent /?foo=baskerville_challenge from bypassing firewall.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
		$request_path      = wp_parse_url( $request_uri, PHP_URL_PATH ) ?? $request_uri;
		$is_turnstile_page = (
			preg_match( '~^/baskerville-(challenge|verify|altcha-challenge)/?$~', $request_path ) ||
			filter_has_var( INPUT_GET, 'baskerville_challenge' ) ||
			filter_has_var( INPUT_GET, 'baskerville_verify' ) ||
			filter_has_var( INPUT_GET, 'baskerville_altcha_challenge' ) ||
			filter_has_var( INPUT_POST, 'baskerville_verify' )
		);

		if ( $is_turnstile_page ) {
			return;
		}

		// Check if this is an API request (REST, GraphQL, webhooks, etc.)
		$is_api = $this->core->is_api_request();
		if ( $is_api ) {
			// API requests: apply rate limiting only, no 403 bans
			$rate_limit_enabled = isset( $options['api_rate_limit_enabled'] ) ? $options['api_rate_limit_enabled'] : true;

			if ( $rate_limit_enabled ) {
				$max_requests = isset( $options['api_rate_limit_requests'] ) ? (int) $options['api_rate_limit_requests'] : 100;
				$window_sec   = isset( $options['api_rate_limit_window'] ) ? (int) $options['api_rate_limit_window'] : 60;

				$key   = "api_global_ratelimit:{$ip}";
				$count = $this->core->fc_inc_in_window( $key, $window_sec );

				if ( $count > $max_requests ) {
					// Send 429 Too Many Requests
					http_response_code( 429 );
					header( 'Retry-After: ' . $window_sec );
					header( 'Content-Type: application/json' );

					echo wp_json_encode(
						[
							'error'       => 'rate_limit_exceeded',
							/* translators: %1$d: maximum number of requests, %2$d: time window in seconds */
							'message'     => sprintf( esc_html__( 'Rate limit exceeded. Maximum %1$d requests per %2$d seconds.', 'baskerville-ai-security' ), $max_requests, $window_sec ),
							'retry_after' => $window_sec
						]
					);
					exit;
				}
			}

			// API requests bypass firewall, only rate limiting applies
			return;
		}

		// GeoIP country ban check — identity-based, under Bot & Access Control layer.
		// (applies to frontend requests only, NOT wp-admin)
		$geoip_enabled = $bot_control_enabled && ( isset( $options['geoip_enabled'] ) ? $options['geoip_enabled'] : false );
		$mode          = isset( $options['geoip_mode'] ) ? $options['geoip_mode'] : 'allow_all';

		// Only process GeoIP checks if enabled AND not in "allow_all" mode
		if ( $geoip_enabled && $mode !== 'allow_all' ) {
			$country = $this->core->get_country_by_ip( $ip );

			if ( $country ) {
				$should_block     = false;
				$reason_prefix    = '';
				$country_list_str = '';

				if ( $mode === 'whitelist' ) {
					// Whitelist mode: block if country is NOT in the list
					$country_list_str = isset( $options['whitelist_countries'] ) ? $options['whitelist_countries'] : '';
					if ( ! empty( $country_list_str ) ) {
						$whitelist_countries = array_map( 'trim', array_map( 'strtoupper', explode( ',', $country_list_str ) ) );
						$should_block        = ! in_array( $country, $whitelist_countries, true );
						$reason_prefix       = 'geo-whitelist-blocked';
					}
				} elseif ( $mode === 'blacklist' ) {
					// Blacklist mode: block if country IS in the list
					$country_list_str = isset( $options['blacklist_countries'] ) ? $options['blacklist_countries'] : '';
					if ( ! empty( $country_list_str ) ) {
						$blacklist_countries = array_map( 'trim', array_map( 'strtoupper', explode( ',', $country_list_str ) ) );
						$should_block        = in_array( $country, $blacklist_countries, true );
						$reason_prefix       = 'geo-blacklist-blocked';
					}
				}

				if ( $should_block ) {
					$ua      = sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) );
					$headers = [
						'accept'          => sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT'] ?? '' ) ),
						'accept_language' => sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '' ) ),
						'user_agent'      => $ua,
						'sec_ch_ua'       => sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_CH_UA'] ?? '' ) ),
						'server_protocol' => sanitize_text_field( wp_unslash( $_SERVER['SERVER_PROTOCOL'] ?? '' ) ),
					];

					$evaluation     = $this->aiua->baskerville_score_fp( [ 'fingerprint' => [] ], [ 'headers' => $headers ] );
					$classification = $this->aiua->classify_client( [ 'fingerprint' => [] ], [ 'headers' => $headers ] );
					$reason         = "{$reason_prefix}:{$country}";

					// Explicit admin policy → 403 for this request. No IP ban: the country
					// lookup is cached, and a ban would outlive a policy change.
					$this->blocklog_once( $ip, $reason, $evaluation, $classification, $ua );

					// Use dedicated GeoIP blocking function - always blocks regardless of ban_bots_403 setting
					$this->send_403_geo_and_exit(
						[
							'reason' => $reason,
							'score'  => $evaluation['score'] ?? null,
							'cls'    => 'geo-banned',
						]
					);
				}
			}
		}

		// AI Bot Company Blocking Check — identity-based, under Bot & Access Control layer.
		$ai_bot_control_enabled = $bot_control_enabled && ( isset( $options['ai_bot_control_enabled'] ) ? $options['ai_bot_control_enabled'] : true );
		if ( $ai_bot_control_enabled ) {
			$ua      = sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) );
			$headers = [
				'accept'          => sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT'] ?? '' ) ),
				'accept_language' => sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '' ) ),
				'user_agent'      => $ua,
				'sec_ch_ua'       => sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_CH_UA'] ?? '' ) ),
				'server_protocol' => sanitize_text_field( wp_unslash( $_SERVER['SERVER_PROTOCOL'] ?? '' ) ),
			];

			$classification = $this->aiua->classify_client( [ 'fingerprint' => [] ], [ 'headers' => $headers ] );
			$cls            = $classification['classification'] ?? '';
			$company        = $classification['details']['company'] ?? $this->aiua->get_ai_bot_company( $ua );

			// ── IP-mismatch block (independent of main mode) ───────────────────
			// Bots that claim to be Anthropic/OpenAI/Google but come from an
			// unrecognised IP are likely scrapers spoofing AI bot user agents.
			if ( $cls === 'ai_bot_unverified' ) {
				$block_unverified = ! isset( $options['block_ai_bot_unverified'] ) || $options['block_ai_bot_unverified'];
				if ( $block_unverified ) {
					$evaluation = $this->aiua->baskerville_score_fp( [ 'fingerprint' => [] ], [ 'headers' => $headers ] );
					$reason     = 'ai-bot-ip-mismatch:' . $company;
					// Block this request by UA signature; no IP ban (the IP may be shared
					// with humans behind the same NAT).
					$this->blocklog_once( $ip, $reason, $evaluation, $classification, $ua );
					$this->send_403_and_exit(
						[
							'reason' => $reason,
							'score'  => $evaluation['score'] ?? null,
							'cls'    => 'ai-bot-ip-mismatch',
						]
					);
				}
				// block_ai_bot_unverified is off → fall through to main mode below
			}

			// ── Per-company blocking (replaces 4-mode system) ──────────────────────
			$ai_classifications = [ 'ai_bot', 'verified_ai_bot', 'ai_bot_unverified' ];
			if ( in_array( $cls, $ai_classifications, true ) ) {
				$blocked_raw   = isset( $options['ai_blocked_companies'] ) ? $options['ai_blocked_companies'] : '';
				$block_unknown = ! isset( $options['ai_block_unknown'] ) || $options['ai_block_unknown'];
				$blocked_keys  = ! empty( $blocked_raw ) ? array_map( 'trim', explode( ',', $blocked_raw ) ) : [];

				$company_key = $this->aiua->get_company_key( $company );
				$is_known    = $company_key !== '';

				$should_block  = false;
				$reason_prefix = '';

				if ( $is_known && ! empty( $blocked_keys ) ) {
					$category     = $this->aiua->get_ai_bot_category( $ua );
					$compound_key = $company_key . '_' . $category;
					if ( in_array( $compound_key, $blocked_keys, true ) ) {
						$should_block  = true;
						$reason_prefix = 'ai-bot-company-blocked';
					}
				}
				if ( ! $should_block && ! $is_known && $block_unknown ) {
					$should_block  = true;
					$reason_prefix = 'ai-bot-unknown-blocked';
				}

				if ( $should_block ) {
					$evaluation = $this->aiua->baskerville_score_fp( [ 'fingerprint' => [] ], [ 'headers' => $headers ] );
					$reason     = "{$reason_prefix}:{$company}";
					// Block this request by UA signature; no IP ban.
					$this->blocklog_once( $ip, $reason, $evaluation, $classification, $ua );
					$this->send_403_and_exit(
						[
							'reason' => $reason,
							'score'  => $evaluation['score'] ?? null,
							'cls'    => 'ai-bot-banned',
						]
					);
				}
			}

			// Log allowed AI bot visits for analytics (1 visit per IP+UA per hour)
			// Return early so regular bot detection doesn't also score and log this request.
			if ( in_array( $cls, [ 'ai_bot', 'verified_ai_bot', 'ai_bot_unverified' ], true ) ) {
				$this->botvisit_once( $ip, $classification, $ua );
				return;
			}
		}

		// Check if this is a public HTML page (GET/HEAD with HTML Accept header)
		// Burst protection and bot detection only apply to public HTML pages
		if ( ! $this->core->is_public_html_request() ) {
			return;
		}

		// Honeypot suspects (Bot & Access Control layer): the IP followed the hidden
		// honeypot link — challenge it (click required) instead of banning. Humans behind
		// the same IP pass with one click; bots that never interact stay stuck.
		if ( $bot_control_enabled && ( $suspect = $this->core->fc_get( "suspect:{$ip}" ) ) ) {
			$s_ua     = sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) );
			$s_reason = 'suspect:' . ( is_array( $suspect ) ? ( $suspect['reason'] ?? 'honeypot' ) : 'honeypot' );
			// true = holds a pass → continue normal checks; false = no provider → log-only
			$this->escalate_to_challenge(
				$ip,
				$s_reason,
				[
					'score'   => 100,
					'reasons' => [ $s_reason ]
				],
				[
					'classification' => 'suspect',
					'reason'         => $s_reason
				],
				$s_ua
			);
		}

		// DDoS Protection gate — pattern-based checks (burst, scoring, challenge).
		// When disabled: shadow-log what would happen but take no blocking action.
		if ( ! $ddos_enabled ) {
			if ( defined( 'BASKERVILLE_DEBUG' ) && BASKERVILLE_DEBUG ) {
				$shadow_ua = sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) );
				wpsec_log( '[DDoS Protection OFF] shadow mode — skipping burst/score/challenge for ' . $ip . ' ua=' . substr( $shadow_ua, 0, 80 ) );
			}
			return;
		}

		// If there's a valid FP cookie — suppress no-JS triggers
		$fp_cookie = $this->core->read_fp_cookie();
		if ( $fp_cookie ) {
			$this->core->fc_set( "fp_seen_ip:{$ip}", 1, (int) get_option( 'baskerville_fp_seen_ttl_sec', 180 ) );
		}

		// Headers for server-side heuristics
		$ua      = sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ?? '' ) );
		$headers = [
			'accept'          => sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT'] ?? '' ) ),
			'accept_language' => sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '' ) ),
			'user_agent'      => $ua,
			'sec_ch_ua'       => sanitize_text_field( wp_unslash( $_SERVER['HTTP_SEC_CH_UA'] ?? '' ) ),
			'server_protocol' => sanitize_text_field( wp_unslash( $_SERVER['SERVER_PROTOCOL'] ?? '' ) ),
		];

		// 0) Already banned?
		if ( $ban = $this->get_ban( $ip ) ) {
			// if it's a verified crawler — remove the ban
			if ( ( $ban['cls'] ?? '' ) === 'verified_bot' ) {
				$this->core->fc_delete( "ban:{$ip}" );
				// if it's a geo-ban, check if GeoIP blocking is still enabled
				// Check both cls field and reason prefix to catch all geo-bans
			} elseif ( ( $ban['cls'] ?? '' ) === 'geo-banned' || strpos( $ban['reason'] ?? '', 'geo-' ) === 0 ) {
				// Get fresh options to check current GeoIP settings (avoid stale cache)
				$fresh_options       = get_option( 'baskerville_settings', array() );
				$geoip_still_enabled = isset( $fresh_options['geoip_enabled'] ) ? $fresh_options['geoip_enabled'] : false;
				$geoip_mode          = isset( $fresh_options['geoip_mode'] ) ? $fresh_options['geoip_mode'] : 'allow_all';
				// If GeoIP is now disabled or set to allow_all, clear the geo-ban and allow request
				if ( ! $geoip_still_enabled || $geoip_mode === 'allow_all' ) {
					$this->core->fc_delete( "ban:{$ip}" );
					// Clear all burst counters and give grace period to get cookie
					$this->core->fc_delete( "nocookie_burst:{$ip}" );
					$this->core->fc_delete( "nojs_cnt:{$ip}" );
					// Set grace period flag - allows IP to bypass burst protection temporarily (60 seconds)
					// This gives the user time to load the page and receive the Baskerville cookie
					$this->core->fc_set( "geo_grace:{$ip}", 1, 60 );
					// Skip all remaining firewall checks - geo-ban was just cleared
					return;
				} else {
					// GeoIP still active - enforce the ban
					$evaluation     = [
						'score'   => (int) ( $ban['score'] ?? 0 ),
						'reasons' => [ 'cached-ban' ]
					];
					$classification = [
						'classification' => (string) ( $ban['cls'] ?? 'bot' ),
						'reason'         => (string) ( $ban['reason'] ?? 'cached-ban' ),
					];
					$this->blocklog_once(
						$ip,
						(string) ( $ban['reason'] ?? 'cached-ban' ),
						$evaluation,
						$classification,
						$ua,
						600
					);
					$this->send_403_geo_and_exit( $ban );
				}
			} else {
				$evaluation     = [
					'score'   => (int) ( $ban['score'] ?? 0 ),
					'reasons' => [ 'cached-ban' ]
				];
				$classification = [
					'classification' => (string) ( $ban['cls'] ?? 'bot' ),
					'reason'         => (string) ( $ban['reason'] ?? 'cached-ban' ),
				];
				$this->blocklog_once(
					$ip,
					(string) ( $ban['reason'] ?? 'cached-ban' ),
					$evaluation,
					$classification,
					$ua,
					600
				);
				$this->send_403_and_exit( $ban );
			}
		}

		// Helpers
		$looks_like_browser = $this->aiua->looks_like_browser_ua( $ua );
		$vc                 = $this->aiua->verify_crawler_ip( $ip, $ua );

		// Check if verified crawlers should be allowed (default: true)
		$allow_verified   = ! isset( $options['allow_verified_crawlers'] ) || $options['allow_verified_crawlers'];
		$verified_crawler = $allow_verified && ( $vc['claimed'] && $vc['verified'] );

		// Check if has valid session cookie on arrival
		$has_valid_cookie = $this->core->arrival_has_valid_cookie();

		// Check if burst protection is enabled (default: true)
		// Use new burst_protection_enabled field, fallback to legacy enable_burst_protection
		$burst_enabled = isset( $options['burst_protection_enabled'] )
			? $options['burst_protection_enabled']
			: ( ! isset( $options['enable_burst_protection'] ) || $options['enable_burst_protection'] );

		// Check for grace period (after geo-ban was cleared, user needs time to get cookie)
		$has_grace_period = (bool) $this->core->fc_get( "geo_grace:{$ip}" );

		// Early score evaluation for Turnstile challenge decision
		$evaluation     = $this->aiua->baskerville_score_fp( [ 'fingerprint' => [] ], [ 'headers' => $headers ] );
		$classification = $this->aiua->classify_client( [ 'fingerprint' => [] ], [ 'headers' => $headers ] );
		$risk           = (int) ( $evaluation['score'] ?? 0 );

		// Challenge check (Under Attack Mode / borderline scores)
		if ( isset( $GLOBALS['baskerville_turnstile'] ) ) {
			$turnstile      = $GLOBALS['baskerville_turnstile'];
			$baskerville_id = $this->core->get_cookie_id();

			if ( defined( 'BASKERVILLE_DEBUG' ) && BASKERVILLE_DEBUG && ! headers_sent() ) {
				$ip_cache_val   = $this->core->fc_get( "turnstile_pass:{$ip}" );
				$invalidated_at = (int) get_option( 'baskerville_pass_invalidated_at', 0 );
				$options_dbg    = get_option( 'baskerville_settings', [] );
				header( 'X-Bsk-Under-Attack: '   . ( empty( $options_dbg['turnstile_under_attack'] ) ? '0' : '1' ) );
				header( 'X-Bsk-Altcha-Enabled: ' . ( empty( $options_dbg['altcha_enabled'] ) ? '0' : '1' ) );
				header( 'X-Bsk-Pass-Cookie: '    . ( isset( $_COOKIE['baskerville_pass'] ) ? '1' : '0' ) );
				header( 'X-Bsk-Pass-Cache: '     . ( $ip_cache_val ? (int) $ip_cache_val : '0' ) );
				header( 'X-Bsk-Invalidated-At: ' . $invalidated_at );
				header( 'X-Bsk-Challenge-Provider: ' . ( $options_dbg['challenge_provider'] ?? 'altcha' ) );
				header( 'X-Bsk-Should-Challenge: '   . ( $turnstile->should_challenge( $risk, $baskerville_id ) ? '1' : '0' ) );
			}

			if ( $turnstile->should_challenge( $risk, $baskerville_id ) ) {
				$turnstile->redirect_to_challenge();
			}
		}

		// 1) no-cookie burst: ANY IP without valid cookie making too many requests
		if ( $burst_enabled && ! $has_valid_cookie && ! $verified_crawler && ! $has_grace_period ) {
			$window_sec = (int) get_option( 'baskerville_nocookie_window_sec', 60 );
			$threshold  = (int) get_option( 'baskerville_nocookie_threshold', 10 );
			$cnt        = $this->core->fc_inc_in_window( "nocookie_burst:{$ip}", $window_sec );

			if ( $cnt > $threshold ) {
				$reason = "no-cookie-burst>{$threshold}/{$window_sec}s";
				$this->challenge_or_rate_limit( $ip, $reason, $evaluation, $classification, $ua, $looks_like_browser, $window_sec );
				return; // holds a valid pass
			}
		}

		// 3) no-JS burst: count only pages for which we haven't seen FP "recently"
		$fp_seen_recent = (bool) $this->core->fc_get( "fp_seen_ip:{$ip}" );
		if ( $burst_enabled && ! $fp_seen_recent && ! $verified_crawler && ! $has_grace_period ) {
			$window_sec = (int) get_option( 'baskerville_nojs_window_sec', 60 );
			$threshold  = (int) get_option( 'baskerville_nojs_threshold', 20 );
			$cnt        = $this->core->fc_inc_in_window( "nojs_cnt:{$ip}", $window_sec );

			if ( $cnt > $threshold ) {
				$reason = "nojs-burst>{$threshold}/{$window_sec}s";
				$this->challenge_or_rate_limit( $ip, $reason, $evaluation, $classification, $ua, $looks_like_browser, $window_sec );
				return; // holds a valid pass
			}
		}

		// 4) Non-browser UA (and not a "good" crawler): fast burst block
		$ua_l                  = strtolower( $ua );
		$nonbrowser_signatures = [
			'curl',
			'wget',
			'python-requests',
			'go-http-client',
			'httpie',
			'libcurl',
			'java',
			'okhttp',
			'node-fetch',
			'axios',
			'aiohttp',
			'urllib',
			'postmanruntime',
			'insomnia',
			'restsharp',
			'powershell',
			'httpclient',
			'http.rb',
			'ruby',
			'perl',
			'traefik',
			'kube-probe',
			'healthcheck',
			'pingdom',
			'datadog',
			'sumologic'
		];
		$is_nonbrowser         = false;
		foreach ( $nonbrowser_signatures as $sig ) {
			if ( strpos( $ua_l, $sig ) !== false ) {
				$is_nonbrowser = true; break; }
		}

		// Also flag suspiciously short or simple UA strings (likely custom bots)
		if ( ! $is_nonbrowser && strlen( $ua ) > 0 && strlen( $ua ) < 30 ) {
			// Check if it looks like a browser (contains mozilla, chrome, safari, firefox, edge, opera)
			$browser_keywords    = [ 'mozilla', 'chrome', 'safari', 'firefox', 'edge', 'opera', 'msie', 'trident' ];
			$has_browser_keyword = false;
			foreach ( $browser_keywords as $keyword ) {
				if ( strpos( $ua_l, $keyword ) !== false ) {
					$has_browser_keyword = true;
					break;
				}
			}
			// If UA is short AND doesn't contain browser keywords, it's suspicious
			if ( ! $has_browser_keyword ) {
				$is_nonbrowser = true;
			}
		}

		if ( $burst_enabled && $is_nonbrowser && ! $verified_crawler && ! $has_grace_period ) {
			$window_sec = (int) get_option( 'baskerville_nocookie_window_sec', 60 );
			$threshold  = (int) get_option( 'baskerville_nocookie_threshold', 10 );

			// "does it have a valid cookie on entry?" — use the core public method
			$no_cookie = ! $this->core->arrival_has_valid_cookie();
			$key       = $no_cookie ? "nbua_nocookie_cnt:{$ip}" : "nbua_cnt:{$ip}";
			$cnt       = $this->core->fc_inc_in_window( $key, $window_sec );

			if ( $no_cookie && $cnt > $threshold ) {
				// Non-browser client: a challenge is pointless — rate-limit this request only.
				$reason = "nonbrowser-ua-burst>{$threshold}/{$window_sec}s";
				$this->challenge_or_rate_limit( $ip, $reason, $evaluation, $classification, $ua, false, $window_sec );
			}
			// threshold not exceeded yet — allow through
		}

		// 5) High risk from server headers + doesn't look like a browser
		// (evaluation and classification already computed above for Turnstile check)

		// Check if we should ban all detected bots (not just bad_bot)
		$ban_all_bots    = isset( $options['ban_all_detected_bots'] ) && $options['ban_all_detected_bots'];
		$cls             = $classification['classification'] ?? '';
		$is_bannable_bot = ( $cls === 'bad_bot' ) || ( $ban_all_bots && $cls === 'bot' );

		if ( $burst_enabled && $is_bannable_bot && ! $verified_crawler ) {
			$window_sec = (int) get_option( 'baskerville_nocookie_window_sec', 60 );
			$threshold  = (int) get_option( 'baskerville_nocookie_threshold', 10 );
			$cnt        = $this->core->fc_inc_in_window( "bot_cnt:{$ip}", $window_sec );

			// Log to stats if >= 3 requests (but don't ban yet)
			// Use gate to log only once per IP per window
			if ( $cnt >= 3 ) {
				$gate_key = "bot_logged:{$ip}";
				if ( ! $this->core->fc_get( $gate_key ) ) {
					$this->core->fc_set( $gate_key, 1, $window_sec );
					$cookie_id = $this->core->get_cookie_id();
					$this->stats->save_visit_stats(
						$ip,
						$cookie_id ?? '',
						$evaluation,
						$classification,
						$ua,
						'firewall',
						null,
						null  // Not banned yet
					);
				}
			}

			// Threshold exceeded → challenge (browser-like UA) or per-request 429
			if ( $cnt > $threshold ) {
				$reason = $ban_all_bots ? 'classified-bot-burst' : 'classified-bad-bot-burst';
				$this->challenge_or_rate_limit( $ip, $reason, $evaluation, $classification, $ua, $looks_like_browser, $window_sec );
				return; // holds a valid pass
			}
		}

		// 6) Instant ban for high-risk non-browser visitors
		$instant_ban_threshold = isset( $options['instant_ban_threshold'] ) ? (int) $options['instant_ban_threshold'] : 85;
		if ( $risk >= $instant_ban_threshold && ! $looks_like_browser && ! $verified_crawler ) {
			// Very suspicious — 403 this request (no IP ban: the next request is
			// evaluated on its own, so a shared IP doesn't take others down with it).
			$reason = "high-risk-nonbrowser>={$instant_ban_threshold}";
			$this->blocklog_once( $ip, $reason, $evaluation, $classification, $ua );
			$this->send_403_and_exit(
				[
					'reason' => $reason,
					'score'  => $risk,
					'cls'    => $classification['classification'] ?? null,
				]
			);
		}

		// 6) (optional) additional policies can be added here
	}
}
