package com.library.authservice.client;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.util.List;

@Component
public class MemberServiceRestClient implements MemberServiceClient {

	private final RestClient restClient;

	public MemberServiceRestClient(RestClient.Builder restClientBuilder,
			@Value("${member-service.base-url}") String memberServiceBaseUrl) {
		this.restClient = restClientBuilder.baseUrl(memberServiceBaseUrl).build();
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
