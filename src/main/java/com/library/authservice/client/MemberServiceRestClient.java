package com.library.authservice.client;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.util.List;

@Component
public class MemberServiceRestClient implements MemberServiceClient {

	private static final String CLIENT_REGISTRATION_ID = "member-service-client";

	private final RestClient restClient;

	public MemberServiceRestClient(RestClient.Builder restClientBuilder,
			OAuth2AuthorizedClientManager authorizedClientManager,
			@Value("${member-service.base-url}") String memberServiceBaseUrl) {
		this.restClient = restClientBuilder
				.baseUrl(memberServiceBaseUrl)
				.requestInterceptor((request, body, execution) -> {
					OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
							.withClientRegistrationId(CLIENT_REGISTRATION_ID)
							.principal(CLIENT_REGISTRATION_ID)
							.build();
					OAuth2AuthorizedClient authorizedClient = authorizedClientManager.authorize(authorizeRequest);
					if (authorizedClient != null) {
						request.getHeaders().setBearerAuth(authorizedClient.getAccessToken().getTokenValue());
					}
					return execution.execute(request, body);
				})
				.build();
	}

	@Override
	public boolean memberExistsByEmail(String email) {
		List<MemberSummary> members = this.restClient.get()
				.uri(uriBuilder -> uriBuilder.path("/api/members").queryParam("email", email).build())
				.retrieve()
				.body(new ParameterizedTypeReference<List<MemberSummary>>() {
				});
		return members != null && !members.isEmpty();
	}
}
