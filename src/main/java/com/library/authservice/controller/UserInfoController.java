package com.library.authservice.controller;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Hand-rolled in place of Spring Authorization Server's built-in OIDC userinfo endpoint, which
 * hard-requires an ID Token to exist on the authorization ({@code OidcUserInfoAuthenticationProvider}
 * throws {@code invalid_token} otherwise) — something our custom password grant deliberately never
 * issues. This reads claims directly off whatever access token the resource-server filter
 * ({@code DefaultSecurityConfig}) already validated, regardless of which grant produced it.
 */
@RestController
public class UserInfoController {

	@GetMapping("/userinfo")
	public Map<String, Object> userInfo(@AuthenticationPrincipal Jwt jwt) {
		return jwt.getClaims();
	}
}
