package com.library.authservice.dto;

import com.library.authservice.entity.AppUserRole;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.UUID;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class RegisterUserResponse {

	private UUID id;
	private String email;
	private AppUserRole role;
	private Instant createdAt;
}
