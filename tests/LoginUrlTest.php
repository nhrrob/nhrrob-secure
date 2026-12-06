<?php
namespace NHRRob\Secure\Tests;

use NHRRob\Secure\Services\LoginUrl;
use PHPUnit\Framework\TestCase;

/**
 * Which pages answer "Not found" while the sign-in address is moved (issue #36).
 */
class LoginUrlTest extends TestCase {

	public function testLoginPageIsHidden() {
		$this->assertTrue( LoginUrl::is_hidden_page( 'wp-login.php', '/wp-login.php', false ) );
		$this->assertTrue( LoginUrl::is_hidden_page( 'WP-LOGIN.php', '/index.php', false ) );
		$this->assertTrue( LoginUrl::is_hidden_page( 'index.php/wp-login.php', '/index.php', true ) );
	}

	public function testSignupPageIsHiddenOnSingleSiteOnly() {
		$this->assertTrue( LoginUrl::is_hidden_page( 'wp-signup.php', '/wp-signup.php', false ) );
		$this->assertTrue( LoginUrl::is_hidden_page( 'blog/wp-signup.php', '/blog/wp-signup.php', false ) );
		$this->assertFalse( LoginUrl::is_hidden_page( 'wp-signup.php', '/wp-signup.php', true ) );
	}

	public function testOtherPagesAreNotHidden() {
		$this->assertFalse( LoginUrl::is_hidden_page( 'sample-page', '/index.php', false ) );
		$this->assertFalse( LoginUrl::is_hidden_page( 'wp-activate.php', '/wp-activate.php', false ) );
		$this->assertFalse( LoginUrl::is_hidden_page( '', '/index.php', false ) );
	}
}
