<?php
namespace NHRRob\Secure\Tests;

use PHPUnit\Framework\TestCase;

/**
 * The two-factor sign-in step loads its script from a file, keeps the trust
 * choice, and can be sent again after Back (#44).
 *
 * The script itself runs in the browser, which this suite does not have, so
 * these tests read the file and the PHP that loads it. They catch the three
 * behaviours going away, not how the browser runs them.
 */
class TwoFactorScriptTest extends TestCase {

	private function plugin_dir() {
		return dirname( __DIR__ );
	}

	private function script() {
		return (string) file_get_contents( $this->plugin_dir() . '/assets/js/two-factor.js' );
	}

	public function testTheScriptLivesInAFile() {
		$this->assertFileExists( $this->plugin_dir() . '/assets/js/two-factor.js' );
	}

	public function testOnlyDataGoesInlineAndTheFileIsEnqueued() {
		$php = (string) file_get_contents( $this->plugin_dir() . '/includes/Services/TwoFactor.php' );

		$this->assertStringContainsString( 'NHRROB_SECURE_ASSETS . \'/js/two-factor.js\'', $php, 'the sign-in step must load the asset file' );
		$this->assertStringContainsString( "'nhrrob-secure-two-factor'", $php );
		$this->assertStringContainsString( 'nhrrobSecureTwoFactor', $php, 'the page must hand over data only' );
		$this->assertStringNotContainsString( 'auto_submit_script', $php, 'the auto-submit must not be a PHP string any more' );
		$this->assertStringNotContainsString( 'passkey_script', $php, 'the passkey script must not be a PHP string any more' );
	}

	public function testAutoSubmitStepsAsideForTheTrustCheckbox() {
		$script = $this->script();

		$this->assertStringContainsString( 'nhrrob_secure_trust', $script, 'the script must look for the trust checkbox' );
		$this->assertMatchesRegularExpression(
			'/getElementById\( \'nhrrob_secure_trust\' \)[^;]*\)\s*\{\s*return;/',
			$script,
			'a shown trust checkbox must stop the auto-submit'
		);
	}

	public function testBusyIsResetWhenThePageComesBackFromTheCache() {
		$script = $this->script();

		$this->assertStringContainsString( 'pageshow', $script );
		$this->assertStringContainsString( 'persisted', $script );
		$this->assertMatchesRegularExpression( '/if \( e\.persisted \)[^}]*busy = false/', $script );
	}

	public function testAutoSubmitRunsOnlyOutsideThePasskeyStep() {
		$this->assertStringContainsString( 'if ( config.code )', $this->script() );
	}
}
