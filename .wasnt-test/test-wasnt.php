<?php
// phpcs:ignoreFile -- dev-only harness, never shipped.
/**
 * Test-only harness for issue 30. Dev only, never shipped.
 * Run inside WordPress: WASNT_PASS=<admin password> wp eval-file .wasnt-test/test-wasnt.php
 * Needs the mail capture mu-plugin writing /tmp/wasnt-mail.log.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

global $wpdb;

wp_cache_flush();
$pass    = getenv( 'WASNT_PASS' ) ? getenv( 'WASNT_PASS' ) : '';
$fail    = [];
$checks  = 0;
$check   = function ( $label, $ok ) use ( &$fail, &$checks ) {
	++$checks;
	if ( ! $ok ) {
		$fail[] = $label;
	}
	echo ( $ok ? 'PASS ' : 'FAIL ' ) . $label . "\n";
};

$admin = get_user_by( 'login', 'admin' );
if ( ! $admin || '' === $pass ) {
	echo "Need an admin user and the WASNT_PASS env var\n";
	exit( 2 );
}

// Clean slate for this test user.
delete_user_meta( $admin->ID, \NHRRob\Secure\Services\Access::META_KNOWN );
\WP_Session_Tokens::get_instance( $admin->ID )->destroy_all();
\NHRRob\Secure\Core\Settings::update( [ 'login_notify' => true, 'login_notify_roles' => [ 'administrator' ], 'login_url_enabled' => false ] );
\NHRRob\Secure\Core\Settings::flush();

// Grab every mail. Mail is sent during the sign-in HTTP request, in another
// PHP process, so the harness reads the captures the mu-plugin wrote to a file.
// Start from an empty file so leftovers from an earlier run cannot pass as new.
$mail_file = '/tmp/wasnt-mail.log';
if ( file_exists( $mail_file ) ) {
	unlink( $mail_file );
}
$collect = function () use ( $mail_file ) {
	$found = [];
	if ( is_readable( $mail_file ) ) {
		foreach ( file( $mail_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES ) as $line ) {
			$row = json_decode( $line, true );
			if ( is_array( $row ) ) {
				$found[] = $row;
			}
		}
	}
	return $found;
};
$latest = function ( $needle ) use ( $collect ) {
	$all = $collect();
	for ( $i = count( $all ) - 1; $i >= 0; --$i ) {
		$subject = isset( $all[ $i ]['subject'] ) ? (string) $all[ $i ]['subject'] : '';
		$message = isset( $all[ $i ]['message'] ) ? (string) $all[ $i ]['message'] : '';
		if ( false !== strpos( $subject, $needle ) || false !== strpos( $message, $needle ) ) {
			return $message;
		}
	}
	return '';
};
$link_from = function ( $body ) {
	return preg_match( '#https?://[^\s]+nhrrob_secure_wasnt=[A-Za-z0-9]+#', $body, $m ) ? $m[0] : '';
};
// The harness runs inside the container; the site URL host is the gateway there.
$site_host = getenv( 'WASNT_HOST' ) ? getenv( 'WASNT_HOST' ) : 'host.docker.internal';
$rewrite = function ( $url ) use ( $site_host ) {
	return preg_replace( '#^https?://[^/]+(:8899)?#', 'http://' . $site_host . ':8899', $url );
};
$get = function ( $url, $cookies = [] ) use ( $rewrite ) {
	$url = $rewrite( $url );
	// phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_init -- test harness.
	$ch = curl_init( $url );
	curl_setopt_array(
		$ch,
		[
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_HEADER         => true,
			CURLOPT_FOLLOWLOCATION => false,
			CURLOPT_TIMEOUT        => 15,
			CURLOPT_COOKIE         => implode( '; ', $cookies ),
		]
	);
	$raw  = (string) curl_exec( $ch );
	$code = (int) curl_getinfo( $ch, CURLINFO_RESPONSE_CODE );
	curl_close( $ch );
	$split  = strpos( $raw, "\r\n\r\n" );
	$head   = false === $split ? $raw : substr( $raw, 0, $split );
	$body   = false === $split ? '' : substr( $raw, $split + 4 );
	$jar    = $cookies;
	foreach ( explode( "\n", $head ) as $line ) {
		if ( 0 === stripos( $line, 'Set-Cookie:' ) ) {
			$pair = trim( explode( ';', trim( substr( $line, 11 ) ) )[0] );
			$name = explode( '=', $pair, 2 )[0];
			$jar  = array_values( array_filter( $jar, function ( $c ) use ( $name ) { return 0 !== strpos( $c, $name . '=' ); } ) );
			$jar[] = $pair;
		}
	}
	return [ $code, $body, $jar, $head ];
};
$login = function ( $ua, $jar_in = [] ) use ( $get, $pass, $rewrite ) {
	$jar = $jar_in;
	$r   = $get( wp_login_url(), $jar );
	$jar = $r[2];
	$ch  = curl_init( $rewrite( wp_login_url() ) );
	$body = 'log=admin&pwd=' . urlencode( $pass ) . '&wp-submit=Log+In&redirect_to=' . urlencode( admin_url() ) . '&testcookie=1';
	curl_setopt_array(
		$ch,
		[
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_HEADER         => true,
			CURLOPT_FOLLOWLOCATION => false,
			CURLOPT_TIMEOUT        => 15,
			CURLOPT_COOKIE         => implode( '; ', array_merge( $jar, [ 'wordpress_test_cookie=WP+Cookie+check' ] ) ),
			CURLOPT_POST           => true,
			CURLOPT_POSTFIELDS     => $body,
			CURLOPT_USERAGENT      => $ua,
		]
	);
	$raw  = (string) curl_exec( $ch );
	$code = (int) curl_getinfo( $ch, CURLINFO_RESPONSE_CODE );
	curl_close( $ch );
	$jar2 = $jar;
	foreach ( explode( "\n", $raw ) as $line ) {
		if ( 0 === stripos( $line, 'Set-Cookie:' ) ) {
			$pair = trim( explode( ';', trim( substr( $line, 11 ) ) )[0] );
			$name = explode( '=', $pair, 2 )[0];
			$jar2 = array_values( array_filter( $jar2, function ( $c ) use ( $name ) { return 0 !== strpos( $c, $name . '=' ); } ) );
			$jar2[] = $pair;
		}
	}
	return [ $code, $jar2 ];
};

// 1. First sign-in teaches the browser; no mail.
list( $code, $jar ) = $login( 'WasntTest Browser A' );
$check( 'first sign-in works', 302 === $code || 200 === $code );
wp_cache_flush();
$known = get_user_meta( $admin->ID, \NHRRob\Secure\Services\Access::META_KNOWN, true );
$check( 'first sign-in teaches the browser and sends no mail', is_array( $known ) && '' === $latest( 'New sign-in to your account' ) );

// 2. Same browser jar again: no mail.
list( $code, $jar ) = $login( 'WasntTest Browser A', $jar );
$check( 'known browser sends no mail', '' === $latest( 'New sign-in to your account' ) );

// 3. New browser: mail with a link.
$sessions_before = count( \WP_Session_Tokens::get_instance( $admin->ID )->get_all() );
list( $code, $jar_new ) = $login( 'WasntTest Browser B' );
$body = $latest( 'New sign-in to your account' );
$link = $link_from( $body );
$check( 'new browser sends mail with a wasnt-me link', '' !== $link );

// 4. An application password exists, then the link is opened.
if ( class_exists( 'WP_Application_Passwords' ) ) {
	\WP_Application_Passwords::create_new_application_password( $admin->ID, [ 'name' => 'wasnt-test' ] );
	$check( 'application password created', is_array( \WP_Application_Passwords::get_user_application_passwords( $admin->ID ) ) && count( \WP_Application_Passwords::get_user_application_passwords( $admin->ID ) ) > 0 );
}
$rows_before = count( \NHRRob\Secure\Core\Activity::rows() );
list( $code, $rbody, $rjar, $rhead ) = $get( $link );
$check( 'link redirects to the sign-in page with the secured flag', 302 === $code && false !== strpos( $rhead, 'nhrrob_secure_secured=1' ) );
// The reset ran in the HTTP request; this process still holds the old rows cached.
wp_cache_flush();
$sessions_after = count( \WP_Session_Tokens::get_instance( $admin->ID )->get_all() );
$check( 'all sessions ended (' . $sessions_before . ' before, ' . $sessions_after . ' after)', 0 === $sessions_after );
$u2 = get_userdata( $admin->ID );
$check( 'old password no longer works', ! wp_check_password( $pass, $u2->user_pass ) );
$hash_after_reset = $u2->user_pass;
if ( class_exists( 'WP_Application_Passwords' ) ) {
	$apps = \WP_Application_Passwords::get_user_application_passwords( $admin->ID );
	$check( 'application passwords cleared', ! is_array( $apps ) || 0 === count( $apps ) );
}
// Forgotten means an empty list. A deleted row would read as "first sign-in"
// and stay silent about the next new browser.
$known_after = get_user_meta( $admin->ID, \NHRRob\Secure\Services\Access::META_KNOWN, true );
$check( 'known browsers forgotten (empty list kept)', is_array( $known_after ) && 0 === count( $known_after ) );
$logged = false;
foreach ( \NHRRob\Secure\Core\Activity::rows() as $row ) {
	if ( 'user' === $row['k'] && 'wasnt_me' === $row['a'] ) {
		$logged = true;
		break;
	}
}
$check( 'event logged', $logged );

// 5. The link works once: a second open must say expired and change nothing.
list( $code, $rbody, $rjar, $rhead ) = $get( $link );
wp_cache_flush();
$u3 = get_userdata( $admin->ID );
$check( 'second open reports expired and changes nothing', 302 === $code && false !== strpos( $rhead, 'nhrrob_secure_wasnt_expired=1' ) && $u3 && $hash_after_reset === $u3->user_pass );

	// 6. Moved login address: the link target still answers, and the redirect goes to the moved page.
\NHRRob\Secure\Core\Settings::update( [ 'login_url_enabled' => true, 'login_slug' => 'wasnt-test-door' ] );
\NHRRob\Secure\Core\Settings::flush();
$url  = \NHRRob\Secure\Services\LoginUrl::url();
$test = \NHRRob\Secure\Services\LoginUrl::test( 'wasnt-test-door' );
if ( 'unknown' === $test ) {
	// The site cannot reach its own localhost from inside the container; fetch the moved address from here instead.
	$r    = $get( \NHRRob\Secure\Services\LoginUrl::url( 'wasnt-test-door' ) );
	$test = false !== strpos( $r[1], 'id="loginform"' ) ? 'ok' : 'failed';
}
$check( 'moved login address serves the form (' . $test . ')', 'ok' === $test );
list( $code, $rbody ) = $get( add_query_arg( 'nhrrob_secure_wasnt', 'bogus-token', home_url( '/' ) ) );
$check( 'home page wasnt-me param handled without a server error', $code < 500 );
\NHRRob\Secure\Core\Settings::update( [ 'login_url_enabled' => false, 'login_slug' => '' ] );
\NHRRob\Secure\Core\Settings::flush();

// Restore a known password for later runs. The checks above read the meta
// cache, which the HTTP requests refreshed; drop it so the restore is final.
wp_cache_delete( $admin->ID, 'user_meta' );
wp_set_password( $pass, $admin->ID );
wp_cache_delete( $admin->ID, 'user_meta' );

echo "RESULT: {$checks} checks, " . count( $fail ) . " failed\n";
foreach ( $fail as $f ) {
	echo "FAILED: $f\n";
}
exit( $fail ? 1 : 0 );
