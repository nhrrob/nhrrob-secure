/**
 * Two-factor code step on the sign-in page.
 *
 * Passkey method: "Use your passkey" asks the browser for the passkey and
 * sends the response with the form. Other methods: the form is sent on its
 * own once the field holds six digits; recovery codes (ten characters)
 * still go through the Verify button.
 */
( function () {
	const field = document.getElementById( 'nhrrob_secure_code' );
	if ( ! field || ! field.form ) {
		return;
	}
	const form = field.form;
	const go = document.getElementById( 'nhrrob_secure_pk_go' );

	if ( go ) {
		const options = JSON.parse( go.dataset.options );
		const dec = ( s ) =>
			Uint8Array.from(
				window.atob( s.replace( /-/g, '+' ).replace( /_/g, '/' ) ),
				( c ) => c.charCodeAt( 0 )
			);
		const enc = ( b ) =>
			window
				.btoa( String.fromCharCode( ...new Uint8Array( b ) ) )
				.replace( /\+/g, '-' )
				.replace( /\//g, '_' )
				.replace( /=+$/, '' );
		const set = ( k, v ) => {
			document.getElementById( 'nhrrob_secure_pk_' + k ).value = v;
		};
		const fail = () => {
			document.getElementById( 'nhrrob_secure_pk_error' ).hidden = false;
		};

		go.addEventListener( 'click', () => {
			if ( ! window.PublicKeyCredential ) {
				fail();
				return;
			}
			window.navigator.credentials
				.get( {
					publicKey: {
						challenge: dec( options.challenge ),
						rpId: options.rpId,
						timeout: options.timeout,
						userVerification: options.userVerification,
						allowCredentials: options.allowCredentials.map(
							( c ) => ( { type: c.type, id: dec( c.id ) } )
						),
					},
				} )
				.then( ( c ) => {
					set( 'id', enc( c.rawId ) );
					set( 'client', enc( c.response.clientDataJSON ) );
					set( 'auth', enc( c.response.authenticatorData ) );
					set( 'sig', enc( c.response.signature ) );
					form.submit();
				} )
				.catch( fail );
		} );
		return;
	}

	let busy = false;
	form.addEventListener( 'submit', ( e ) => {
		if ( busy ) {
			e.preventDefault();
		}
		busy = true;
	} );
	// A page restored by Back must be sendable again.
	window.addEventListener( 'pageshow', ( e ) => {
		if ( e.persisted ) {
			busy = false;
		}
	} );
	field.addEventListener( 'input', () => {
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
} )();
