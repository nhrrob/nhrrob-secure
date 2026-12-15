<?php
/**
 * Alert on a sign-in from a new country.
 *
 * @package NHRRob\Secure
 */

namespace NHRRob\Secure\Services;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use NHRRob\Secure\Core\Ip;
use NHRRob\Secure\Core\Settings;

/**
 * Emails a user of a chosen role when their account signs in from a country
 * it has not signed in from before. The country is the country rule's (Cloudflare).
 */
class NewCountry {

	const META = 'nhrrob_secure_countries';

	/**
	 * Register the hooks.
	 *
	 * @return void
	 */
	public function hooks() {
		if ( Settings::get( 'country_notify' ) ) {
			add_action( 'wp_login', [ $this, 'notify' ], 20, 2 );
		}
	}

	/**
	 * After a sign-in: remember the country, and email the user when it is new.
	 *
	 * @param string   $login Username.
	 * @param \WP_User $user  User.
	 * @return void
	 */
	public function notify( $login, $user ) {
		if ( ! $user instanceof \WP_User || ! array_intersect( (array) $user->roles, (array) Settings::get( 'country_notify_roles' ) ) ) {
			return;
		}
		$country = Firewall::country();
		$known   = get_user_meta( $user->ID, self::META, true );
		if ( '' === $country || ( is_array( $known ) && in_array( $country, $known, true ) ) ) {
			return;
		}
		// Twenty countries per account; the oldest go first.
		update_user_meta( $user->ID, self::META, array_slice( array_merge( is_array( $known ) ? $known : [], [ $country ] ), -20 ) );

		// The first sign-in after the feature is switched on only learns the country.
		if ( ! is_array( $known ) ) {
			return;
		}
		$name  = class_exists( 'Locale' ) ? \Locale::getDisplayRegion( '-' . $country, get_locale() ) : '';
		$agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 160 ) : '';
		wp_mail(
			$user->user_email,
			/* translators: %s: site name. */
			sprintf( __( '[%s] Sign-in to your account from a new country', 'nhrrob-secure' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ),
			implode(
				"\n",
				[
					/* translators: %s: username. */
					sprintf( __( 'Your account %s was just signed in to from a country it has not signed in from before.', 'nhrrob-secure' ), $user->user_login ),
					'',
					/* translators: %s: country name. */
					sprintf( __( 'Country: %s', 'nhrrob-secure' ), '' !== $name && $name !== $country ? $name . ' (' . $country . ')' : $country ),
					/* translators: %s: date and time. */
					sprintf( __( 'When: %s', 'nhrrob-secure' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ) ),
					/* translators: %s: IP address. */
					sprintf( __( 'Address: %s', 'nhrrob-secure' ), Ip::client() ),
					/* translators: %s: browser user agent. */
					sprintf( __( 'Browser: %s', 'nhrrob-secure' ), $agent ),
					'',
					__( 'If this was you, there is nothing to do. If it was not, change your password now:', 'nhrrob-secure' ),
					wp_lostpassword_url(),
				]
			)
		);
	}
}
