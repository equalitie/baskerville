<?php

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Cloudflare Turnstile integration for Baskerville
 * Adds Turnstile challenge to login, registration, comment forms,
 * and provides challenge page for borderline bot scores
 */
class Baskerville_Turnstile {

	private $site_key;
	private $secret_key;
	private $enabled;
	private $challenge_borderline;
	private $borderline_min;
	private $borderline_max;
	private $under_attack;

	/** @var Baskerville_Core */
	private $core;

	/** @var Baskerville_Stats */
	private $stats;

	public function __construct( $core = null, $stats = null ) {
		$options = get_option( 'baskerville_settings', array() );
		// Note: ddos_protection_enabled does NOT gate form widgets (login/comment/register) —
		// those are Bot & Access Control, not DDoS. The firewall already gates challenge
		// redirects via its own ddos_enabled check before calling should_challenge().
		$this->enabled              = isset( $options['turnstile_enabled'] ) ? (bool) $options['turnstile_enabled'] : false;
		$this->site_key             = isset( $options['turnstile_site_key'] ) ? $options['turnstile_site_key'] : '';
		$this->secret_key           = isset( $options['turnstile_secret_key'] ) ? $options['turnstile_secret_key'] : '';
		$this->challenge_borderline = isset( $options['turnstile_challenge_borderline'] ) ? (bool) $options['turnstile_challenge_borderline'] : false;
		$this->borderline_min       = isset( $options['turnstile_borderline_min'] ) ? (int) $options['turnstile_borderline_min'] : 40;
		$this->borderline_max       = isset( $options['turnstile_borderline_max'] ) ? (int) $options['turnstile_borderline_max'] : 70;
		$this->under_attack         = isset( $options['turnstile_under_attack'] ) ? (bool) $options['turnstile_under_attack'] : false;
		$this->core                 = $core;
		$this->stats                = $stats;
	}

	/**
	 * Check if Turnstile is fully enabled and configured
	 */
	public function is_enabled() {
		return $this->enabled && ! empty( $this->site_key ) && ! empty( $this->secret_key );
	}

	/**
	 * Initialize hooks if Turnstile is enabled and configured
	 */
	public function init() {
		// Always register routes (needed for challenge page)
		add_action( 'init', array( $this, 'register_routes' ) );
		add_filter( 'query_vars', array( $this, 'add_query_vars' ) );
		add_action( 'template_redirect', array( $this, 'handle_routes' ), 1 );

		if ( ! $this->enabled || empty( $this->site_key ) || empty( $this->secret_key ) ) {
			return;
		}

		// Login form
		add_action( 'login_form', array( $this, 'render_turnstile_widget' ) );
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_turnstile_script' ) );
		add_filter( 'authenticate', array( $this, 'verify_login' ), 999, 3 );

		// Registration form
		add_action( 'register_form', array( $this, 'render_turnstile_widget' ) );
		add_filter( 'registration_errors', array( $this, 'verify_registration' ), 10, 3 );

		// Comment form
		add_action( 'comment_form_after_fields', array( $this, 'render_turnstile_widget' ) );
		add_action( 'comment_form_logged_in_after', array( $this, 'render_turnstile_widget' ) );
		add_filter( 'preprocess_comment', array( $this, 'verify_comment' ) );

		// Enqueue script on frontend for comments
		add_action( 'wp_enqueue_scripts', array( $this, 'maybe_enqueue_frontend_script' ) );
	}

	/**
	 * Add query vars
	 */
	public function add_query_vars( $vars ) {
		$vars[] = 'baskerville_challenge';
		$vars[] = 'baskerville_verify';
		return $vars;
	}

	/**
	 * Register challenge and verify routes
	 */
	public function register_routes() {
		add_rewrite_rule(
			'^baskerville-challenge/?$',
			'index.php?baskerville_challenge=1',
			'top'
		);
		add_rewrite_rule(
			'^baskerville-verify/?$',
			'index.php?baskerville_verify=1',
			'top'
		);

		// Auto-flush rewrite rules once if our rules are missing (version-based check)
		$flush_version = '1.0';
		if ( get_option( 'baskerville_turnstile_flush_version' ) !== $flush_version ) {
			flush_rewrite_rules();
			update_option( 'baskerville_turnstile_flush_version', $flush_version );
		}
	}

	/**
	 * Handle challenge and verify routes
	 */
	public function handle_routes() {
		$request_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';

		// Support ALL methods: rewrite rules, query params, AND direct URL path matching
		$is_challenge = get_query_var( 'baskerville_challenge' )
			|| filter_has_var( INPUT_GET, 'baskerville_challenge' )
			|| preg_match( '#/baskerville-challenge/?(\?|$)#', $request_uri );

		$is_verify = get_query_var( 'baskerville_verify' )
			|| filter_has_var( INPUT_GET, 'baskerville_verify' )
			|| filter_has_var( INPUT_POST, 'baskerville_verify' )
			|| preg_match( '#/baskerville-verify/?(\?|$)#', $request_uri );

		if ( $is_challenge ) {
			$this->render_challenge_page();
			exit;
		}

		if ( $is_verify ) {
			$this->handle_verify();
			exit;
		}

	}

	/**
	 * Check if visitor should be challenged (called from firewall)
	 * @param int $score Bot score
	 * @param string $baskerville_id Cookie ID
	 * @return bool
	 */
	public function should_challenge( $score, $baskerville_id ) {
		// Must be enabled and configured
		if ( ! $this->enabled || empty( $this->site_key ) || empty( $this->secret_key ) ) {
			return false;
		}

		// Check if already passed challenge (cookie or server-side cache)
		if ( $this->has_valid_pass() ) {
			return false;
		}

		// Under Attack Mode: challenge everyone (even without cookie)
		if ( $this->under_attack ) {
			return true;
		}

		// Normal mode: need borderline challenge enabled and cookie
		if ( ! $this->challenge_borderline ) {
			return false;
		}

		// Must have cookie for borderline check
		if ( empty( $baskerville_id ) ) {
			return false;
		}

		// Check if score is in borderline range
		return $score >= $this->borderline_min && $score <= $this->borderline_max;
	}

	/**
	 * Check if visitor has valid pass (cookie OR server-side cache).
	 * CDN/edge proxies (like Deflect) may strip cookies on GET requests
	 * before forwarding to origin. Server-side cache ensures the pass
	 * is still recognized even when the cookie is stripped.
	 */
	public function has_valid_pass() {
		// First check cookie (fast path)
		if ( $this->has_pass_cookie() ) {
			return true;
		}

		// Fallback: check server-side file cache by IP
		// This handles the case where CDN strips baskerville_pass cookie
		if ( $this->core ) {
			$ip = Baskerville_Core::get_client_ip();
			if ( ! empty( $ip ) ) {
				$cached_ts = $this->core->fc_get( "turnstile_pass:{$ip}" );
				if ( $cached_ts ) {
					// Respect admin-triggered invalidation
					$invalidated_at = (int) get_option( 'baskerville_pass_invalidated_at', 0 );
					if ( $invalidated_at === 0 || (int) $cached_ts >= $invalidated_at ) {
						return true;
					}
				}
			}
		}

		return false;
	}

	/**
	 * Check if visitor has valid pass cookie
	 */
	public function has_pass_cookie() {
		if ( ! isset( $_COOKIE['baskerville_pass'] ) ) {
			return false;
		}

		$pass_data = sanitize_text_field( wp_unslash( $_COOKIE['baskerville_pass'] ) );

		// Cookie format: timestamp.hash (using dot to avoid URL encoding issues with colon)
		$parts = explode( '.', $pass_data );
		if ( count( $parts ) !== 2 ) {
			// Legacy format support: timestamp:hash (may have URL encoding issues)
			$parts = explode( ':', $pass_data );
			if ( count( $parts ) !== 2 ) {
				return false;
			}
		}

		$timestamp = (int) $parts[0];
		$hash      = $parts[1];

		// Check if expired (24 hours)
		if ( time() - $timestamp > 86400 ) {
			return false;
		}

		// Reject cookies issued before admin cleared the pass cache
		$invalidated_at = (int) get_option( 'baskerville_pass_invalidated_at', 0 );
		if ( $invalidated_at > 0 && $timestamp < $invalidated_at ) {
			return false;
		}

		// Verify hash (current format: not bound to baskerville_id)
		$expected_hash = $this->generate_pass_hash( $timestamp );
		if ( hash_equals( $expected_hash, $hash ) ) {
			return true;
		}

		// Legacy fallback: hash was bound to baskerville_id (before mobile redirect loop fix)
		$baskerville_id = isset( $_COOKIE['baskerville_id'] ) ? sanitize_text_field( wp_unslash( $_COOKIE['baskerville_id'] ) ) : '';
		if ( ! empty( $baskerville_id ) ) {
			$secret      = get_option( 'baskerville_cookie_secret', 'default_secret' );
			$legacy_hash = hash_hmac( 'sha256', $timestamp . $baskerville_id, $secret );
			if ( hash_equals( $legacy_hash, $hash ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Generate pass cookie hash
	 * Note: We intentionally do NOT bind this hash to baskerville_id or IP.
	 * The baskerville_id cookie is IP-bound and gets regenerated when the IP changes
	 * (common on mobile/cellular networks), which would invalidate the pass cookie
	 * and cause a redirect loop. The pass cookie is HttpOnly+Secure+SameSite=Lax,
	 * so the forgery risk without per-user binding is minimal.
	 */
	private function generate_pass_hash( $timestamp ) {
		$secret = get_option( 'baskerville_cookie_secret', 'default_secret' );

		return hash_hmac( 'sha256', 'baskerville_pass.' . $timestamp, $secret );
	}

	/**
	 * Set pass cookie after successful challenge
	 */
	private function set_pass_cookie() {
		$timestamp = time();
		$hash      = $this->generate_pass_hash( $timestamp );
		$value     = $timestamp . '.' . $hash;

		// Prevent nginx fastcgi_cache from storing this Set-Cookie header.
		header( 'X-Accel-Expires: 0' );

		setcookie(
			'baskerville_pass',
			$value,
			array(
				'expires'  => time() + 86400, // 24 hours
				'path'     => '/',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);

		// Inject into $_COOKIE for current request
		$_COOKIE['baskerville_pass'] = $value;

		// Also store pass in server-side file cache by IP.
		// CDN/edge (Deflect) may strip cookies on GET requests before
		// forwarding to origin, so the cookie alone is unreliable.
		if ( $this->core ) {
			$ip = Baskerville_Core::get_client_ip();
			if ( ! empty( $ip ) ) {
				$this->core->fc_set( "turnstile_pass:{$ip}", $timestamp, 86400 );
			}
		}
	}

	/**
	 * Redirect to challenge page
	 * @param string $return_url URL to return after challenge
	 */
	public function redirect_to_challenge( $return_url = null ) {
		if ( $return_url === null ) {
			$return_url = ( is_ssl() ? 'https://' : 'http://' ) .
				( isset( $_SERVER['HTTP_HOST'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) : '' ) .
				( isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/' );
		}

		$challenge_url = home_url( '/' ) . '?baskerville_challenge=1&return=' . rawurlencode( $return_url );

		// Log challenge redirect
		$this->log_challenge_event( 'redirect', null );

		// Prevent CDN/EQpress caching of redirects - must be before any output
		if ( ! headers_sent() ) {
			// Vary by Cookie so EQpress/CDN creates separate cache entries
			// for requests with vs without baskerville_pass cookie.
			// Without this, EQpress caches the 302 redirect and serves it
			// even to visitors who already passed the challenge.
			header( 'Vary: Cookie' );
			header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private' );
			header( 'Pragma: no-cache' );
			header( 'Expires: Wed, 11 Jan 1984 05:00:00 GMT' );
			header( 'X-Baskerville-Redirect: challenge' );
			// Tell EQpress/nginx this is not cacheable
			header( 'X-Accel-Expires: 0' );

			// Debug headers to diagnose challenge loop
			$has_cookie = isset( $_COOKIE['baskerville_pass'] ) ? '1' : '0';
			header( 'X-Bsk-HasPassCookie: ' . $has_cookie );
			header( 'X-Bsk-CodeVer: v3-server-pass' );

			// Check server-side pass cache
			$ip          = Baskerville_Core::get_client_ip();
			$server_pass = ( $this->core && ! empty( $ip ) ) ? $this->core->fc_get( "turnstile_pass:{$ip}" ) : null;
			header( 'X-Bsk-ServerPass: ' . ( $server_pass ? '1' : '0' ) );

			if ( isset( $_COOKIE['baskerville_pass'] ) ) {
				$raw = sanitize_text_field( wp_unslash( $_COOKIE['baskerville_pass'] ) );
				// Show first 20 chars of cookie value
				header( 'X-Bsk-PassVal: ' . substr( $raw, 0, 20 ) );
				$parts = explode( '.', $raw );
				if ( count( $parts ) === 2 ) {
					$ts  = (int) $parts[0];
					$age = time() - $ts;
					header( 'X-Bsk-PassAge: ' . $age . 's' );
					header( 'X-Bsk-PassExpired: ' . ( $age > 86400 ? '1' : '0' ) );
					$expected = $this->generate_pass_hash( $ts );
					header( 'X-Bsk-HashMatch: ' . ( hash_equals( $expected, $parts[1] ) ? '1' : '0' ) );
					header( 'X-Bsk-ExpectedPrefix: ' . substr( $expected, 0, 8 ) );
					header( 'X-Bsk-ActualPrefix: ' . substr( $parts[1], 0, 8 ) );
				} else {
					header( 'X-Bsk-PassParts: ' . count( $parts ) );
					// Try colon separator
					$parts2 = explode( ':', $raw );
					header( 'X-Bsk-ColonParts: ' . count( $parts2 ) );
				}
			}

			// Show baskerville_id status too
			$bid = isset( $_COOKIE['baskerville_id'] ) ? sanitize_text_field( wp_unslash( $_COOKIE['baskerville_id'] ) ) : 'none';
			header( 'X-Bsk-BId: ' . substr( $bid, 0, 30 ) );

			// Check presence of specific plugin cookies (CDN may strip baskerville_pass before it reaches origin)
			$bsk_cookies = array( 'baskerville_pass', 'baskerville_id', 'baskerville_show_widgets' );
			$found       = array();
			foreach ( $bsk_cookies as $name ) {
				if ( isset( $_COOKIE[ $name ] ) ) {
					$found[] = $name;
				}
			}
			header( 'X-Bsk-PluginCookies: ' . implode( ',', $found ) );
		}
		nocache_headers();

		wp_safe_redirect( $challenge_url );
		exit;
	}

	/**
	 * Render challenge page
	 */
	private function render_challenge_page() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$return_url = isset( $_GET['return'] ) ? esc_url_raw( wp_unslash( $_GET['return'] ) ) : home_url( '/' );

		// Validate return URL is same domain
		$return_host = wp_parse_url( $return_url, PHP_URL_HOST );
		$site_host   = wp_parse_url( home_url(), PHP_URL_HOST );
		if ( $return_host !== $site_host ) {
			$return_url = home_url( '/' );
		}

		// Prevent CDN caching of challenge page (stale nonce would break verification)
		if ( ! headers_sent() ) {
			header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private' );
			header( 'Pragma: no-cache' );
			header( 'Expires: Wed, 11 Jan 1984 05:00:00 GMT' );
		}
		nocache_headers();

		$site_name = get_bloginfo( 'name' );
		?>
		<!DOCTYPE html>
		<html <?php language_attributes(); ?>>
		<head>
			<meta charset="<?php bloginfo( 'charset' ); ?>">
			<meta name="viewport" content="width=device-width, initial-scale=1.0">
			<meta name="robots" content="noindex, nofollow">
			<title><?php echo esc_html__( 'Security Check', 'baskerville-ai-security' ) . ' - ' . esc_html( $site_name ); ?></title>
			<?php
			wp_register_script( 'cloudflare-turnstile-challenge', 'https://challenges.cloudflare.com/turnstile/v0/api.js', array(), '1.0', false ); // phpcs:ignore PluginCheck.CodeAnalysis.EnqueuedResourceOffloading.OffloadedContent -- Cloudflare Turnstile API must be loaded from Cloudflare servers
			wp_print_scripts( 'cloudflare-turnstile-challenge' );
			wp_register_style( 'baskerville-challenge', plugins_url( 'assets/css/challenge.css', BASKERVILLE_PLUGIN_FILE ), array(), BASKERVILLE_VERSION );
			wp_print_styles( 'baskerville-challenge' );
			?>
		</head>
		<body>
			<div class="challenge-container">
				<div class="challenge-icon">🛡️</div>
				<h1><?php esc_html_e( 'Security Check', 'baskerville-ai-security' ); ?></h1>
				<p><?php esc_html_e( 'Please complete this security check to continue to the website. This helps us prevent automated access.', 'baskerville-ai-security' ); ?></p>

				<div id="error-message" class="error-message"></div>

				<form method="POST" action="<?php echo esc_url( home_url( '/?baskerville_verify=1' ) ); ?>" id="challenge-form">
					<input type="hidden" name="return" value="<?php echo esc_attr( $return_url ); ?>">
					<?php wp_nonce_field( 'baskerville_challenge', 'baskerville_nonce' ); ?>

					<div class="turnstile-wrapper">
						<div class="cf-turnstile"
							 data-sitekey="<?php echo esc_attr( $this->site_key ); ?>"
							 data-callback="onTurnstileSuccess"
							 data-error-callback="onTurnstileError"
							 data-theme="light">
						</div>
					</div>
				</form>

				<p class="site-name"><?php echo esc_html( $site_name ); ?></p>
			</div>

			<?php
			$challenge_js = 'var RETURN_URL = ' . wp_json_encode( esc_url( $return_url ) ) . ';'
				. 'var ERROR_MSG = ' . wp_json_encode( __( 'Verification failed. Please refresh and try again.', 'baskerville-ai-security' ) ) . ';'
				. 'function onTurnstileSuccess(token) {'
				. '  var form = document.getElementById("challenge-form");'
				. '  if (!form) return;'
				. '  var formData = new FormData(form);'
				. '  fetch(form.action, {'
				. '    method: "POST",'
				. '    body: formData,'
				. '    credentials: "same-origin",'
				. '    headers: { "X-Requested-With": "XMLHttpRequest" }'
				. '  })'
				. '  .then(function(res) {'
				. '    if (res.ok) {'
				. '      window.location.replace(RETURN_URL);'
				. '    } else {'
				. '      document.getElementById("error-message").textContent = "Verification failed.";'
				. '      document.getElementById("error-message").style.display = "block";'
				. '    }'
				. '  })'
				. '  .catch(function() { form.submit(); });'
				. '}'
				. 'function onTurnstileError(error) {'
				. '  console.error("Turnstile error:", error);'
				. '  var errorDiv = document.getElementById("error-message");'
				. '  errorDiv.textContent = ERROR_MSG;'
				. '  errorDiv.style.display = "block";'
				. '}';
			wp_register_script( 'baskerville-challenge-handler', false, array( 'cloudflare-turnstile-challenge' ), BASKERVILLE_VERSION, true );
			wp_add_inline_script( 'baskerville-challenge-handler', $challenge_js );
			wp_print_scripts( 'baskerville-challenge-handler' );
			?>
		</body>
		</html>
		<?php
	}

	/**
	 * Handle verify endpoint
	 */
	private function handle_verify() {
		// Verify nonce
		if ( ! isset( $_POST['baskerville_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['baskerville_nonce'] ) ), 'baskerville_challenge' ) ) {
			$this->log_challenge_event( 'fail', 'invalid_nonce' );
			wp_die( esc_html__( 'Security check failed. Please try again.', 'baskerville-ai-security' ), esc_html__( 'Error', 'baskerville-ai-security' ), array( 'response' => 403 ) );
		}

		// Get token
		$token = isset( $_POST['cf-turnstile-response'] ) ? sanitize_text_field( wp_unslash( $_POST['cf-turnstile-response'] ) ) : '';

		if ( empty( $token ) ) {
			$this->log_challenge_event( 'fail', 'missing_token' );
			wp_die( esc_html__( 'Please complete the security check.', 'baskerville-ai-security' ), esc_html__( 'Error', 'baskerville-ai-security' ), array( 'response' => 403 ) );
		}

		// Verify with Cloudflare
		$result = $this->verify_token( $token );

		// Get return URL
		$return_url = isset( $_POST['return'] ) ? esc_url_raw( wp_unslash( $_POST['return'] ) ) : home_url( '/' );

		// Validate return URL
		$return_host = wp_parse_url( $return_url, PHP_URL_HOST );
		$site_host   = wp_parse_url( home_url(), PHP_URL_HOST );
		if ( $return_host !== $site_host ) {
			$return_url = home_url( '/' );
		}

		if ( is_wp_error( $result ) ) {
			// Log failure
			$this->log_challenge_event( 'fail', $result->get_error_code() );

			// Show error and redirect back to challenge
			wp_die(
				esc_html( $result->get_error_message() ) . '<br><br><a href="' . esc_url( home_url( '/?baskerville_challenge=1&return=' . rawurlencode( $return_url ) ) ) . '">' . esc_html__( 'Try again', 'baskerville-ai-security' ) . '</a>',
				esc_html__( 'Verification Failed', 'baskerville-ai-security' ),
				array( 'response' => 403 )
			);
		}

		// Success! Set pass cookie via 200 response (not 302).
		// CDN edge (Deflect) may strip Set-Cookie from 302 redirects or intercept
		// the POST with its own managed challenge. A 200 HTML page with meta refresh
		// ensures the browser stores the cookie before navigating.
		$this->set_pass_cookie();
		$this->log_challenge_event( 'pass', null );

		if ( ! headers_sent() ) {
			header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private' );
			header( 'Pragma: no-cache' );
			header( 'Expires: Wed, 11 Jan 1984 05:00:00 GMT' );
			// Debug: show what cookie value was set
			$set_val = isset( $_COOKIE['baskerville_pass'] ) ? sanitize_text_field( wp_unslash( $_COOKIE['baskerville_pass'] ) ) : 'NOT_SET';
			header( 'X-Bsk-VerifySetVal: ' . substr( $set_val, 0, 20 ) );
			header( 'X-Bsk-VerifyCodeVer: v3-server-pass' );
			// Secret prefix for consistency check
			$secret = get_option( 'baskerville_cookie_secret', 'default_secret' );
			header( 'X-Bsk-VerifySecretPfx: ' . substr( $secret, 0, 6 ) );
		}
		nocache_headers();

		// Flush any WordPress output buffers so the HTML actually reaches the browser
		while ( ob_get_level() ) {
			ob_end_clean();
		}

		$safe_url = esc_url( $return_url );
		?>
		<!DOCTYPE html>
		<html>
		<head>
			<meta charset="utf-8">
			<meta http-equiv="refresh" content="0;url=<?php echo esc_attr( $safe_url ); ?>">
		</head>
		<body>
			<?php
			wp_register_script( 'baskerville-redirect', false, array(), BASKERVILLE_VERSION, false );
			wp_add_inline_script( 'baskerville-redirect', 'window.location.replace(' . wp_json_encode( $safe_url ) . ');' );
			wp_print_scripts( 'baskerville-redirect' );
			?>
		</body>
		</html>
		<?php
		exit;
	}

	/**
	 * Log challenge event to database
	 * @param string $result 'redirect', 'pass', 'fail'
	 * @param string|null $reason Failure reason if applicable
	 */
	private function log_challenge_event( $result, $reason ) {
		global $wpdb;

		$ip             = Baskerville_Core::get_client_ip();
		$baskerville_id = isset( $_COOKIE['baskerville_id'] ) ? sanitize_text_field( wp_unslash( $_COOKIE['baskerville_id'] ) ) : '';
		$user_agent     = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';

		// Truncate baskerville_id to fit varchar(100)
		$baskerville_id = substr( $baskerville_id, 0, 100 );

		// Short event type to fit varchar(16): ts_redir, ts_pass, ts_fail
		$short_result = $result;
		if ( $result === 'redirect' ) {
			$short_result = 'redir';
		}
		$event_type = 'ts_' . $short_result; // ts_redir, ts_pass, ts_fail

		$table_name = $wpdb->prefix . 'baskerville_stats';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$wpdb->insert(
			$table_name,
			array(
				'visit_key'             => wp_generate_uuid4(),
				'ip'                    => $ip,
				'baskerville_id'        => $baskerville_id,
				'timestamp_utc'         => current_time( 'mysql', true ),
				'event_type'            => $event_type,
				'block_reason'          => $reason,
				'user_agent'            => $user_agent,
				'score'                 => 0,
				'classification'        => 'turnstile',
				'had_fp'                => ! empty( $baskerville_id ) ? 1 : 0,
				'evaluation_json'       => '{}',
				'score_reasons'         => '',
				'classification_reason' => 'turnstile_challenge',
			),
			array( '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%d', '%s', '%s', '%s' )
		);

	}

	/**
	 * Render Turnstile widget for forms
	 */
	public function render_turnstile_widget() {
		?>
		<div class="cf-turnstile"
			 data-sitekey="<?php echo esc_attr( $this->site_key ); ?>"
			 data-theme="light">
		</div>
		<noscript>
			<p class="baskerville-noscript-warning"><?php esc_html_e( 'Please enable JavaScript to complete the security check.', 'baskerville-ai-security' ); ?></p>
		</noscript>
		<?php
	}

	/**
	 * Enqueue Turnstile script on login page
	 */
	public function enqueue_turnstile_script() {
		wp_enqueue_script( 'cloudflare-turnstile', 'https://challenges.cloudflare.com/turnstile/v0/api.js', array(), '1.0', true ); // phpcs:ignore PluginCheck.CodeAnalysis.EnqueuedResourceOffloading.OffloadedContent -- Cloudflare Turnstile API must be loaded from Cloudflare servers
	}

	/**
	 * Enqueue script on frontend if on a page with comments
	 */
	public function maybe_enqueue_frontend_script() {
		if ( is_singular() && comments_open() ) {
			wp_enqueue_script( 'cloudflare-turnstile', 'https://challenges.cloudflare.com/turnstile/v0/api.js', array(), '1.0', true ); // phpcs:ignore PluginCheck.CodeAnalysis.EnqueuedResourceOffloading.OffloadedContent -- Cloudflare Turnstile API must be loaded from Cloudflare servers
		}
	}

	/**
	 * Verify Turnstile response
	 * @param string $token The cf-turnstile-response token
	 * @return bool|WP_Error
	 */
	private function verify_token( $token ) {
		if ( empty( $token ) ) {
			return new WP_Error( 'turnstile_missing', __( 'Please complete the security check.', 'baskerville-ai-security' ) );
		}

		$response = wp_remote_post(
			'https://challenges.cloudflare.com/turnstile/v0/siteverify', array( // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- server-to-server CAPTCHA token verification; must be validated against Cloudflare's API using the secret key, which can never be exposed client-side
				'body'    => array(
					'secret'   => $this->secret_key,
					'response' => $token,
					'remoteip' => Baskerville_Core::get_client_ip(),
				),
				'timeout' => 10,
			)
		);

		if ( is_wp_error( $response ) ) {
			// On network error, allow through (fail open)
			return true;
		}

		$body = json_decode( wp_remote_retrieve_body( $response ), true );

		if ( empty( $body['success'] ) ) {
			$error_codes = isset( $body['error-codes'] ) ? implode( ', ', $body['error-codes'] ) : 'unknown';
			return new WP_Error( 'turnstile_failed', __( 'Security check failed. Please try again.', 'baskerville-ai-security' ), $error_codes );
		}

		return true;
	}

	/**
	 * Verify login form
	 */
	public function verify_login( $user, $username, $password ) {
		// Skip if already an error or no username provided
		if ( is_wp_error( $user ) || empty( $username ) ) {
			return $user;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$token = isset( $_POST['cf-turnstile-response'] ) ? sanitize_text_field( wp_unslash( $_POST['cf-turnstile-response'] ) ) : '';

		$result = $this->verify_token( $token );

		if ( is_wp_error( $result ) ) {
			return $result;
		}

		return $user;
	}

	/**
	 * Verify registration form
	 */
	public function verify_registration( $errors, $sanitized_user_login, $user_email ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$token = isset( $_POST['cf-turnstile-response'] ) ? sanitize_text_field( wp_unslash( $_POST['cf-turnstile-response'] ) ) : '';

		$result = $this->verify_token( $token );

		if ( is_wp_error( $result ) ) {
			$errors->add( 'turnstile_error', $result->get_error_message() );
		}

		return $errors;
	}

	/**
	 * Verify comment form
	 */
	public function verify_comment( $commentdata ) {
		// Skip for logged in admins
		if ( current_user_can( 'manage_options' ) ) {
			return $commentdata;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$token = isset( $_POST['cf-turnstile-response'] ) ? sanitize_text_field( wp_unslash( $_POST['cf-turnstile-response'] ) ) : '';

		$result = $this->verify_token( $token );

		if ( is_wp_error( $result ) ) {
			wp_die(
				esc_html( $result->get_error_message() ),
				esc_html__( 'Comment Submission Failed', 'baskerville-ai-security' ),
				array( 'back_link' => true )
			);
		}

		return $commentdata;
	}

	/**
	 * Get challenge statistics for admin
	 * @return array
	 */
	public function get_challenge_stats() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$stats = $wpdb->get_results(
			"SELECT
				event_type,
				COUNT(*) as count
			FROM {$wpdb->prefix}baskerville_stats
			WHERE event_type LIKE 'ts_%'
			AND timestamp_utc > DATE_SUB(NOW(), INTERVAL 7 DAY)
			GROUP BY event_type",
			ARRAY_A
		);

		$result = array(
			'redirects' => 0,
			'passes'    => 0,
			'fails'     => 0,
		);

		foreach ( $stats as $row ) {
			// Event types are: ts_redir, ts_pass, ts_fail
			if ( $row['event_type'] === 'ts_redir' ) {
				$result['redirects'] = (int) $row['count'];
			} elseif ( $row['event_type'] === 'ts_pass' ) {
				$result['passes'] = (int) $row['count'];
			} elseif ( $row['event_type'] === 'ts_fail' ) {
				$result['fails'] = (int) $row['count'];
			}
		}

		// Calculate pass rate (precision = 1 - pass_rate shows how many were actually bots)
		$total_completed     = $result['passes'] + $result['fails'];
		$result['pass_rate'] = $total_completed > 0 ? round( $result['passes'] / $total_completed * 100, 1 ) : 0;
		$result['precision'] = $total_completed > 0 ? round( $result['fails'] / $total_completed * 100, 1 ) : 0;

		return $result;
	}

}
