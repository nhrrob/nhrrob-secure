/**
 * Two-factor sign-in step: the passkey button and the code auto-submit.
 *
 * The page hands over data only, as `window.nhrrobSecureTwoFactor`:
 * `passkey` holds the WebAuthn request options (null when the method is not a
 * passkey), and `code` says whether the auto-submit applies to this step.
 *
 * @package NHRRob\Secure
 */

( function () {
	'use strict';

	var config = window.nhrrobSecureTwoFactor || {};

	/**
	 * Ask the browser for the passkey and submit the response with the form.
	 */
	var passkey = function () {
		var options = config.passkey;
		var go = document.getElementById( 'nhrrob_secure_pk_go' );
		if ( ! options || ! go ) {
			return;
		}

		var dec = function ( s ) {
			s = s.replace( /-/g, '+' ).replace( /_/g, '/' );
			var b = atob( s ), a = new Uint8Array( b.length );
			for ( var i = 0; i < b.length; i++ ) {
				a[ i ] = b.charCodeAt( i );
			}
			return a;
		};
		var enc = function ( b ) {
			var a = new Uint8Array( b ), s = '';
			for ( var i = 0; i < a.length; i++ ) {
				s += String.fromCharCode( a[ i ] );
			}
			return btoa( s ).replace( /\+/g, '-' ).replace( /\//g, '_' ).replace( /=+$/, '' );
		};
		var set = function ( k, v ) {
			document.getElementById( 'nhrrob_secure_pk_' + k ).value = v;
		};
		var fail = function () {
			document.getElementById( 'nhrrob_secure_pk_error' ).hidden = false;
		};

		go.addEventListener( 'click', function () {
			if ( ! window.PublicKeyCredential ) {
				fail();
				return;
			}
			navigator.credentials.get( {
				publicKey: {
					challenge: dec( options.challenge ),
					rpId: options.rpId,
					timeout: options.timeout,
					userVerification: options.userVerification,
					allowCredentials: options.allowCredentials.map( function ( c ) {
						return { type: c.type, id: dec( c.id ) };
					} )
				}
			} )
				.then( function ( c ) {
					set( 'id', enc( c.rawId ) );
					set( 'client', enc( c.response.clientDataJSON ) );
					set( 'auth', enc( c.response.authenticatorData ) );
					set( 'sig', enc( c.response.signature ) );
					go.form.submit();
				} )
				.catch( fail );
		} );
	};

	/**
	 * Send the code form on its own once the field holds six digits (typed,
	 * pasted or filled in by the browser). Recovery codes are ten characters,
	 * so they still go through the Verify button.
	 */
	var autoSubmit = function () {
		var field = document.getElementById( 'nhrrob_secure_code' );
		if ( ! field || ! field.form ) {
			return;
		}
		// The trust checkbox sits below the code field, so a form that leaves on
		// the sixth digit takes away the choice to trust this browser (#44).
		if ( document.getElementById( 'nhrrob_secure_trust' ) ) {
			return;
		}

		var form = field.form, busy = false;

		form.addEventListener( 'submit', function ( e ) {
			if ( busy ) {
				e.preventDefault();
			}
			busy = true;
		} );

		field.addEventListener( 'input', function () {
			if ( busy || ! /^\d{6}$/.test( field.value.replace( /\s+/g, '' ) ) ) {
				return;
			}
			if ( form.requestSubmit ) {
				form.requestSubmit();
			} else {
				busy = true;
				form.submit();
			}
		} );

		// Back or a failed request restores the page from the back/forward cache
		// with `busy` still set, and then nothing could be sent again (#44).
		window.addEventListener( 'pageshow', function ( e ) {
			if ( e.persisted ) {
				busy = false;
			}
		} );
	};

	passkey();
	if ( config.code ) {
		autoSubmit();
	}
} )();
