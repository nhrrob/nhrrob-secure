<?php
/**
 * Temporary access and sign-in notifications.
 *
 * @package NHRRob\Secure
 */

namespace NHRRob\Secure\Services;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use NHRRob\Secure\Core\Activity;
use NHRRob\Secure\Core\Ip;
use NHRRob\Secure\Core\Settings;

/**
 * Two things about who gets in:
 *
 * - An account can be given an end date (support staff, a contractor). After
 *   it the account cannot sign in, its sessions end and its application
 *   passwords stop working. Nothing is deleted.
 * - A user in one of the chosen roles is emailed when their account signs in
 *   on a browser it has not used before. A cookie marks a known browser, so
 *   a new address or a browser update does not cause mail. The email carries
 *   a "This wasn't me" link: opening it (no sign-in needed) gets a random
 *   password nobody knows, ends every session and every application
 *   password, forgets the known browsers and logs the event. The link works
 *   once and for 24 hours, and the token is stored only as a hash.
 */
class Access {

	const META_EXPIRES = 'nhrrob_secure_expires';
	const META_KNOWN   = 'nhrrob_secure_known';

	const WASNT_ACTION = 'nhrrob_secure_wasnt_me';
	const WASNT_TTL    = DAY_IN_SECONDS;

	/**
	 * Whether this sign-in was already checked in this request.
	 *
	 * @var bool
	 */
	private $notified = false;

	/**
	 * Register the hooks.
	 *
	 * @return void
	 */
	public function hooks() {
		// After core has checked the password (20–30) and before the two-factor step (50).
		add_filter( 'authenticate', [ $this, 'refuse_expired' ], 40 );
		add_action( 'init', [ $this, 'end_expired' ], 1 );
		add_filter( 'wp_is_application_passwords_available_for_user', [ $this, 'app_passwords' ], 10, 2 );
		add_action( 'init', [ $this, 'wasnt_me' ] );
		add_filter( 'wp_login_errors', [ $this, 'wasnt_notice' ] );
		if ( Settings::get( 'login_notify' ) ) {
			add_action( 'wp_login', [ $this, 'notify' ], 20, 2 );
			// Sign-ins that only set an auth cookie (most social login plugins) never fire wp_login.
			add_action( 'set_logged_in_cookie', [ $this, 'notify_cookie' ], 20, 6 );
		}
	}

	// ---- Temporary access. ----

	/**
	 * When a user's access ends (0 for never).
	 *
	 * @param int $user_id User id.
	 * @return int Unix time.
	 */
	public static function expires( $user_id ) {
		return (int) get_user_meta( $user_id, self::META_EXPIRES, true );
	}

	/**
	 * Whether an end date has passed. Pure.
	 *
	 * @param int $expires End date (0 for none).
	 * @param int $now     Current time.
	 * @return bool
	 */
	public static function is_over( $expires, $now ) {
		return $expires > 0 && $expires <= $now;
	}

	/**
	 * Give an account an end date, or take it away.
	 *
	 * @param \WP_User $user User.
	 * @param int      $days Days from now; 0 removes the end date.
	 * @return int The new end date (0 for none).
	 */
	public static function set_expiry( $user, $days ) {
		$days = max( 0, min( 365, (int) $days ) );
		if ( 0 === $days ) {
			delete_user_meta( $user->ID, self::META_EXPIRES );
			Activity::record( 'user', 'expiry_off', $user->user_login, Activity::WARNING );
			return 0;
		}
		$until = time() + $days * DAY_IN_SECONDS;
		update_user_meta( $user->ID, self::META_EXPIRES, $until );
		Activity::record( 'user', 'expiry', $user->user_login, Activity::WARNING, [ 'detail' => wp_date( get_option( 'date_format' ), $until ) ] );
		return $until;
	}

	/**
	 * Refuse a correct password for an account whose access has ended.
	 *
	 * @param mixed $user Result of earlier authenticate filters.
	 * @return mixed
	 */
	public function refuse_expired( $user ) {
		if ( $user instanceof \WP_User && self::is_over( self::expires( $user->ID ), time() ) ) {
			return new \WP_Error( 'nhrrob_secure_expired', __( 'Access for this account has ended. Ask an administrator of the site to extend it.', 'nhrrob-secure' ) );
		}
		return $user;
	}

	/**
	 * End the sessions of a signed-in user whose access has just run out.
	 *
	 * @return void
	 */
	public function end_expired() {
		$user_id = get_current_user_id();
		if ( ! $user_id || ! self::is_over( self::expires( $user_id ), time() ) ) {
			return;
		}
		\WP_Session_Tokens::get_instance( $user_id )->destroy_all();
		wp_clear_auth_cookie();
		wp_set_current_user( 0 );
	}

	/**
	 * No application passwords for an account whose access has ended.
	 *
	 * @param bool     $available Whether they are available.
	 * @param \WP_User $user      User.
	 * @return bool
	 */
	public function app_passwords( $available, $user ) {
		return $user instanceof \WP_User && self::is_over( self::expires( $user->ID ), time() ) ? false : $available;
	}

	// ---- Sign-in notifications. ----

	/**
	 * Name of the cookie that marks a browser the account has used.
	 *
	 * @return string
	 */
	private static function cookie() {
		return 'nhrrob_secure_known_' . COOKIEHASH;
	}

	/**
	 * After a sign-in: mark the browser as known, and email the user when it was not.
	 *
	 * @param string   $login Username (unused).
	 * @param \WP_User $user  User.
	 * @return void
	 */
	public function notify( $login, $user ) {
		unset( $login );
		$this->check( $user );
	}

	/**
	 * Catch sign-ins that only set a cookie, where wp_login never fires.
	 *
	 * @param string $cookie     Cookie value (unused).
	 * @param int    $expire     Cookie expiry (unused).
	 * @param int    $expiration Session expiry (unused).
	 * @param int    $user_id    User id.
	 * @param string $scheme     Cookie scheme (unused).
	 * @param string $token      Session token (unused).
	 * @return void
	 */
	public function notify_cookie( $cookie, $expire, $expiration, $user_id, $scheme = '', $token = '' ) {
		unset( $cookie, $expire, $expiration, $scheme, $token );
		if ( $this->notified || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || wp_doing_ajax() ) {
			return;
		}
		$this->check( get_userdata( (int) $user_id ) );
	}

	/**
	 * Pure decision: is this user in one of the roles that get the email? A
	 * super admin counts as administrator.
	 *
	 * @param string[] $roles          The user's roles.
	 * @param string[] $wanted         Roles that get the email.
	 * @param bool     $super_admin    Whether the user is a super admin.
	 * @return bool
	 */
	public static function in_notify_roles( array $roles, array $wanted, $super_admin ) {
		if ( $super_admin && in_array( 'administrator', $wanted, true ) ) {
			return true;
		}
		return (bool) array_intersect( $roles, $wanted );
	}

	/**
	 * Whether the email about this user is wanted now.
	 *
	 * @param \WP_User $user User.
	 * @return bool
	 */
	private static function notify_wanted( $user ) {
		return self::in_notify_roles( (array) $user->roles, (array) Settings::get( 'login_notify_roles' ), is_super_admin( $user->ID ) );
	}

	/**
	 * After a sign-in: mark the browser as known, and email the user when it was not.
	 *
	 * @param \WP_User|false $user User.
	 * @return void
	 */
	private function check( $user ) {
		if ( $this->notified ) {
			return;
		}
		$this->notified = true;
		if ( ! $user instanceof \WP_User || ! self::notify_wanted( $user ) ) {
			return;
		}
		$stored = get_user_meta( $user->ID, self::META_KNOWN, true );
		$known  = is_array( $stored ) ? $stored : [];
		$name   = self::cookie();
		$parts  = isset( $_COOKIE[ $name ] ) ? explode( '|', sanitize_text_field( wp_unslash( $_COOKIE[ $name ] ) ), 2 ) : [];
		if ( 2 === count( $parts ) && (int) $parts[0] === (int) $user->ID && in_array( hash( 'sha256', $parts[1] ), $known, true ) ) {
			return;
		}

		$token   = wp_generate_password( 40, false );
		$known[] = hash( 'sha256', $token );
		// Ten browsers per account is plenty; the oldest go first.
		update_user_meta( $user->ID, self::META_KNOWN, array_slice( $known, -10 ) );
		if ( ! headers_sent() ) {
			setcookie( $name, $user->ID . '|' . $token, time() + YEAR_IN_SECONDS, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true );
		}

		// The first sign-in after the feature is switched on only teaches it the browser.
		if ( ! is_array( $stored ) ) {
			return;
		}
		$agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 160 ) : '';
		$link  = self::wasnt_link( $user );
		wp_mail(
			$user->user_email,
			/* translators: %s: site name. */
			sprintf( __( '[%s] New sign-in to your account', 'nhrrob-secure' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ),
			implode(
				"\n",
				[
					/* translators: %s: username. */
					sprintf( __( 'Your account %s was just signed in to on a browser it has not used before.', 'nhrrob-secure' ), $user->user_login ),
					'',
					/* translators: %s: date and time. */
					sprintf( __( 'When: %s', 'nhrrob-secure' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ) ),
					/* translators: %s: IP address. */
					sprintf( __( 'Address: %s', 'nhrrob-secure' ), Ip::client() ),
					/* translators: %s: browser user agent. */
					sprintf( __( 'Browser: %s', 'nhrrob-secure' ), $agent ),
					'',
					__( 'If this was you, there is nothing to do.', 'nhrrob-secure' ),
					'',
					__( 'If this was not you, open this link within 24 hours. It ends every sign-in on your account, clears every application password and makes your password unusable until you choose a new one. You do not need to sign in first, and it works only once:', 'nhrrob-secure' ),
					$link ? $link : wp_lostpassword_url(),
				]
			)
		);
	}

	// ---- "This wasn't me". ----

	/**
	 * Link for the email, or '' when no token could be stored.
	 *
	 * @param \WP_User $user User.
	 * @return string
	 */
	private static function wasnt_link( $user ) {
		$token = wp_generate_password( 40, false );
		$key   = self::WASNT_ACTION . '_' . hash( 'sha256', $token );
		set_transient( $key, [ 'u' => (int) $user->ID ], self::WASNT_TTL );
		return get_transient( $key ) ? add_query_arg( [ 'nhrrob_secure_wasnt' => $token ], home_url( '/' ) ) : '';
	}

	/**
	 * Seconds left on a wasnt-me transient. There is no core getter for the
	 * timeout, so read the option (or miss on a persistent object cache).
	 *
	 * @param string $key Transient key.
	 * @return int
	 */
	private static function wasnt_left( $key ) {
		if ( wp_using_ext_object_cache() ) {
			return self::WASNT_TTL;
		}
		$timeout = (int) get_option( '_transient_timeout_' . $key, 0 );
		return $timeout > 0 ? max( 0, $timeout - time() ) : self::WASNT_TTL;
	}

	/**
	 * The link was opened: end every session, take every application password
	 * away, forget the known browsers, and give the account a password nobody
	 * knows. The owner then chooses a new one through the lost-password form.
	 *
	 * @return void
	 */
	public function wasnt_me() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the one-time token in the link is the authorization.
		if ( ! isset( $_GET['nhrrob_secure_wasnt'] ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- the one-time token in the link is the authorization, and it is hashed on the next line, never output.
		$token = isset( $_GET['nhrrob_secure_wasnt'] ) ? sanitize_text_field( wp_unslash( $_GET['nhrrob_secure_wasnt'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended -- same token.
		$key   = self::WASNT_ACTION . '_' . hash( 'sha256', $token );
		$data  = '' !== $token ? get_transient( $key ) : false;
		$user  = is_array( $data ) && isset( $data['u'] ) ? get_userdata( (int) $data['u'] ) : false;
		if ( ! $user ) {
			wp_safe_redirect( add_query_arg( 'nhrrob_secure_wasnt_expired', 1, wp_login_url() ) );
			exit;
		}
		// One use: claim the token before changing anything. Two requests racing the
		// same link both read it above; only the one whose delete wins may continue.
		// The clock is kept so a failed step below can put the link back.
		$left = self::wasnt_left( $key );
		if ( true !== delete_transient( $key ) ) {
			wp_safe_redirect( add_query_arg( 'nhrrob_secure_wasnt_expired', 1, wp_login_url() ) );
			exit;
		}

		reset_password( $user, wp_generate_password( 64, true, true ) );
		\WP_Session_Tokens::get_instance( $user->ID )->destroy_all();
		$revoked = $this->revoke_app_passwords( $user->ID );
		if ( ! $revoked ) {
			// The password and sessions are already gone, so what is left can wait:
			// keep the link alive for its remaining time and say recovery is partial.
			set_transient( $key, [ 'u' => (int) $user->ID ], $left > 0 ? $left : HOUR_IN_SECONDS );
			Activity::record( 'user', 'wasnt_me_partial', $user->user_login, Activity::CRITICAL, [ 'user' => 0 ] );
			if ( get_current_user_id() === $user->ID ) {
				wp_clear_auth_cookie();
				wp_set_current_user( 0 );
			}
			wp_safe_redirect( add_query_arg( 'nhrrob_secure_wasnt_partial', 1, wp_login_url() ) );
			exit;
		}
		// An empty list, not a deleted row: a deleted row reads as "first sign-in
		// after switching on", which would stay silent about the next new browser.
		update_user_meta( $user->ID, self::META_KNOWN, [] );
		Activity::record( 'user', 'wasnt_me', $user->user_login, Activity::CRITICAL, [ 'user' => 0 ] );

		if ( get_current_user_id() === $user->ID ) {
			wp_clear_auth_cookie();
			wp_set_current_user( 0 );
		}
		wp_safe_redirect( add_query_arg( 'nhrrob_secure_secured', 1, wp_login_url() ) );
		exit;
	}

	/**
	 * Take every application password away.
	 *
	 * @param int $user_id User id.
	 * @return bool True when none are left (or the class is unavailable).
	 */
	private function revoke_app_passwords( $user_id ) {
		if ( ! class_exists( 'WP_Application_Passwords' ) || ! method_exists( 'WP_Application_Passwords', 'get_user_application_passwords' ) || ! method_exists( 'WP_Application_Passwords', 'delete_application_password' ) ) {
			return true;
		}
		foreach ( \WP_Application_Passwords::get_user_application_passwords( $user_id ) as $item ) {
			if ( isset( $item['uuid'] ) && is_wp_error( \WP_Application_Passwords::delete_application_password( $user_id, $item['uuid'] ) ) ) {
				return false;
			}
		}
		return ! \WP_Application_Passwords::get_user_application_passwords( $user_id );
	}

	/**
	 * Explain a "wasn't me" result on the sign-in screen.
	 *
	 * @param \WP_Error $errors Sign-in screen messages.
	 * @return \WP_Error
	 */
	public function wasnt_notice( $errors ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- a flag that only selects a message.
		if ( isset( $_GET['nhrrob_secure_secured'] ) && $errors instanceof \WP_Error ) {
			$errors->add( 'nhrrob_secure_secured', __( 'Done. Every sign-in on this account has been ended and the password no longer works. Choose a new one with the lost-password form below, then sign in again.', 'nhrrob-secure' ), 'message' );
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- a flag that only selects a message.
		if ( isset( $_GET['nhrrob_secure_wasnt_expired'] ) && $errors instanceof \WP_Error ) {
			$errors->add( 'nhrrob_secure_wasnt_expired', __( 'That link has expired or was already used. If it was not you who signed in, use the lost-password form below to choose a new password.', 'nhrrob-secure' ), 'message' );
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- a flag that only selects a message.
		if ( isset( $_GET['nhrrob_secure_wasnt_partial'] ) && $errors instanceof \WP_Error ) {
			$errors->add( 'nhrrob_secure_wasnt_partial', __( 'Partly done. Every sign-in was ended and the password no longer works, but an application password could not be cleared. Open the same link again to finish, or remove it under Users → Profile → Application Passwords.', 'nhrrob-secure' ), 'message' );
		}
		return $errors;
	}
}
