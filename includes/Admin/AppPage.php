<?php
/**
 * Admin screen host for the React app.
 *
 * @package NHRRob\Secure
 */

namespace NHRRob\Secure\Admin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use NHRRob\Secure\Core\ModuleRegistry;
use NHRRob\Secure\Core\Settings;
use NHRRob\Secure\Services\TwoFactor;

/**
 * Registers Tools → Secure, renders the mount node and enqueues the compiled
 * app — and the small two-factor script on the user's own profile.
 */
class AppPage {

	const SLUG = 'nhrrob-secure';

	/**
	 * Registry supplying the sections the app renders.
	 *
	 * @var ModuleRegistry
	 */
	private $registry;

	/**
	 * Hook suffix of the screen.
	 *
	 * @var string|false
	 */
	private $hook = false;

	/**
	 * Store the registry.
	 *
	 * @param ModuleRegistry $registry Booted module registry.
	 */
	public function __construct( ModuleRegistry $registry ) {
		$this->registry = $registry;
	}

	/**
	 * Hook the menu and assets.
	 *
	 * @return void
	 */
	public function init() {
		add_action( 'admin_menu', [ $this, 'register_menu' ] );
		add_action( 'admin_enqueue_scripts', [ $this, 'enqueue' ] );
		add_filter( 'plugin_action_links_' . plugin_basename( NHRROB_SECURE_FILE ), [ $this, 'action_links' ] );
	}

	/**
	 * Register the screen under Tools.
	 *
	 * @return void
	 */
	public function register_menu() {
		/**
		 * Filter the capability needed to open the Secure screen.
		 *
		 * @param string $capability Capability.
		 */
		$capability = apply_filters( 'nhrrob_secure_menu_capability', 'manage_options' );

		/**
		 * Filters the menu this screen sits under: '' keeps it under Tools, a
		 * parent menu's slug moves it there (one menu for several plugins).
		 *
		 * @param string $parent Parent menu slug, or ''.
		 */
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- shared by every NHR plugin, so it can't carry this one's prefix.
		$parent = (string) apply_filters( 'nhr_admin_parent_menu', '' );

		$this->hook = add_submenu_page(
			'' === $parent ? 'tools.php' : $parent,
			__( 'Secure', 'nhrrob-secure' ),
			__( 'Secure', 'nhrrob-secure' ),
			$capability,
			self::SLUG,
			[ $this, 'render' ]
		);
	}

	/**
	 * Add a Settings link on the Plugins screen.
	 *
	 * @param string[] $links Action links.
	 * @return string[]
	 */
	public function action_links( $links ) {
		// menu_page_url() follows the parent the screen was registered under,
		// so Tools and a shared parent both highlight the right menu item.
		// It returns '' before admin_menu has run, so fall back to admin.php.
		$url = menu_page_url( self::SLUG, false );
		if ( '' === $url ) {
			$url = admin_url( 'admin.php?page=' . self::SLUG );
		}
		$links[] = '<a href="' . esc_url( $url ) . '">' . esc_html__( 'Settings', 'nhrrob-secure' ) . '</a>';
		return $links;
	}

	/**
	 * Output the app's mount node.
	 *
	 * @return void
	 */
	public function render() {
		// The heading and wp-header-end marker make core move admin notices
		// inside .wrap; the app draws its own title bar.
		?>
		<div class="wrap nhrrob-secure-wrap">
			<h1 class="screen-reader-text"><?php esc_html_e( 'Secure', 'nhrrob-secure' ); ?></h1>
			<hr class="wp-header-end">
			<div id="nhrrob-secure-app"></div>
		</div>
		<?php
	}

	/**
	 * Enqueue the app on its screen and the two-factor script on the profile.
	 *
	 * @param string $hook Current admin page hook.
	 * @return void
	 */
	public function enqueue( $hook ) {
		if ( 'profile.php' === $hook && Settings::get( 'twofa_enabled' ) ) {
			\NHRRob\Secure\Services\TwoFactor::enqueue_setup();
			return;
		}
		if ( ! $this->hook || $hook !== $this->hook ) {
			return;
		}

		$modules = [];
		foreach ( $this->registry->get_modules() as $module ) {
			$modules[] = [
				'id'    => $module->id(),
				'label' => $module->label(),
			];
		}

		$boot = [
			'restRoot'   => esc_url_raw( rest_url() ),
			'nonce'      => wp_create_nonce( 'wp_rest' ),
			'pluginName' => __( 'Secure', 'nhrrob-secure' ),
			'version'    => NHRROB_SECURE_VERSION,
			'modules'    => $modules,
			'updatesUrl' => admin_url( 'update-core.php' ),
			'healthUrl'  => admin_url( 'site-health.php' ),
			'profileUrl' => admin_url( 'profile.php#nhrrob-secure-2fa' ),
			'twofaOn'    => TwoFactor::is_on( get_current_user_id() ),
			'locale'     => str_replace( '_', '-', get_user_locale() ),
		];

		/**
		 * Filter the data the app boots with (window.nhrrobSecureApp).
		 *
		 * @param array $boot Boot payload.
		 */
		$boot = apply_filters( 'nhrrob_secure_app_boot', $boot );

		if ( $this->enqueue_bundle( 'index', 'nhrrobSecureApp', $boot ) ) {
			/**
			 * Fires after the app bundle is enqueued. Add-ons enqueue their own
			 * bundle here with 'nhrrob-secure-index' as a dependency.
			 */
			do_action( 'nhrrob_secure_app_enqueued' );
		}
	}

	/**
	 * Make sure the `react-jsx-runtime` script the bundles depend on exists.
	 *
	 * WordPress ships it since 6.6. On 6.0–6.5 a script with a missing
	 * dependency is silently not printed, which would leave an empty screen —
	 * so the same three functions are provided here on top of React.
	 *
	 * @return void
	 */
	public static function jsx_runtime() {
		if ( wp_script_is( 'react-jsx-runtime', 'registered' ) ) {
			return;
		}
		wp_register_script( 'react-jsx-runtime', false, [ 'react' ], NHRROB_SECURE_VERSION, true );
		wp_add_inline_script(
			'react-jsx-runtime',
			'(function(R){function m(s){return function(t,p,k){var q={},n,c=p.children;for(n in p){if("children"!==n){q[n]=p[n];}}if(void 0!==k){q.key=k;}if(void 0===c){return R.createElement(t,q);}return s&&Array.isArray(c)?R.createElement.apply(null,[t,q].concat(c)):R.createElement(t,q,c);};}window.ReactJSXRuntime={jsx:m(false),jsxs:m(true),Fragment:R.Fragment};})(window.React);'
		);
	}

	/**
	 * Enqueue one compiled entry with its stylesheet and boot data.
	 *
	 * @param string $entry  Entry name in admin/build.
	 * @param string $object_name JavaScript global that receives the data.
	 * @param array  $data   Boot data.
	 * @return bool Whether the bundle exists.
	 */
	private function enqueue_bundle( $entry, $object_name, array $data ) {
		$dir   = NHRROB_SECURE_PATH . '/admin/build';
		$asset = $dir . '/' . $entry . '.asset.php';
		if ( ! file_exists( $asset ) ) {
			return false; // Not built yet — run `npm run build`.
		}
		$meta   = require $asset;
		$url    = NHRROB_SECURE_URL . '/admin/build';
		$handle = 'nhrrob-secure-' . $entry;

		self::jsx_runtime();
		wp_enqueue_script( $handle, $url . '/' . $entry . '.js', $meta['dependencies'], $meta['version'], true );
		wp_set_script_translations( $handle, 'nhrrob-secure' );
		wp_localize_script( $handle, $object_name, $data );

		// The build names a stylesheet style-{entry}.css when its source is style.scss, {entry}.css otherwise.
		foreach ( [ 'style-' . $entry . '.css', $entry . '.css' ] as $file ) {
			if ( file_exists( $dir . '/' . $file ) ) {
				// Own version: the asset hash covers the script only.
				wp_enqueue_style( $handle, $url . '/' . $file, [], (string) filemtime( $dir . '/' . $file ) );
				break;
			}
		}
		return true;
	}
}
