package com.library.authservice.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class RegisterUserRequest {

	@NotBlank(message = "email is required")
	@Email(message = "email must be a valid email address")
	private String email;

	@NotBlank(message = "password is required")
	@Size(min = 8, message = "password must be at least 8 characters")
	private String password;
}
