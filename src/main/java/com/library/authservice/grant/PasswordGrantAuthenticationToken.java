package com.library.authservice.grant;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;

import java.util.Map;
import java.util.Set;

/**
 * Authentication token for the custom {@code grant_type=password} grant, extending Spring
 * Authorization Server's own extension point since Resource Owner Password Credentials isn't
 * supported out of the box (it's deprecated in OAuth 2.1).
 */
public class PasswordGrantAuthenticationToken extends OAuth2AuthorizationGrantAuthenticationToken {

	public static final AuthorizationGrantType PASSWORD = new AuthorizationGrantType("password");

	private final String username;
	private final String password;
	private final Set<String> scopes;

	public PasswordGrantAuthenticationToken(String username, String password, Authentication clientPrincipal,
			Set<String> scopes, Map<String, Object> additionalParameters) {
		super(PASSWORD, clientPrincipal, additionalParameters);
		this.username = username;
		this.password = password;
		this.scopes = scopes;
	}

	public String getUsername() {
		return this.username;
	}

	public String getPassword() {
		return this.password;
	}

	public Set<String> getScopes() {
		return this.scopes;
	}
}
