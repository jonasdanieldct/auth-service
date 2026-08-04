package com.library.authservice.controller;

import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * Minimal, hand-written discovery document covering only what this service actually supports
 * (token + jwks + userinfo) — not Spring Authorization Server's generated one, since that
 * advertises OIDC capabilities (like ID Tokens) this service deliberately doesn't provide. Not a
 * strictly spec-complete document, just enough for tooling that expects to find endpoint URLs here.
 */
@RestController
public class OidcDiscoveryController {

	private final AuthorizationServerSettings authorizationServerSettings;

	public OidcDiscoveryController(AuthorizationServerSettings authorizationServerSettings) {
		this.authorizationServerSettings = authorizationServerSettings;
	}

	@GetMapping("/.well-known/openid-configuration")
	public Map<String, Object> discovery() {
		String issuer = this.authorizationServerSettings.getIssuer();
		return Map.of(
				"issuer", issuer,
				"token_endpoint", issuer + "/oauth2/token",
				"jwks_uri", issuer + "/oauth2/jwks",
				"userinfo_endpoint", issuer + "/userinfo",
				"scopes_supported", List.of("openid", "api.access"),
				"response_types_supported", List.of("token"),
				"subject_types_supported", List.of("public"));
	}
}
