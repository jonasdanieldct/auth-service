package com.library.authservice.controller;

import com.library.authservice.dto.RegisterUserRequest;
import com.library.authservice.dto.RegisterUserResponse;
import com.library.authservice.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;

@RestController
@RequestMapping("/api/users")
@RequiredArgsConstructor
public class UserController {

	private final UserService userService;

	@PostMapping("/register")
	public ResponseEntity<RegisterUserResponse> register(@Valid @RequestBody RegisterUserRequest request) {
		RegisterUserResponse created = userService.register(request);
		return ResponseEntity.created(URI.create("/api/users/" + created.getId())).body(created);
	}

	@PostMapping("/register-staff")
	public ResponseEntity<RegisterUserResponse> registerStaff(@Valid @RequestBody RegisterUserRequest request) {
		RegisterUserResponse created = userService.registerStaff(request);
		return ResponseEntity.created(URI.create("/api/users/" + created.getId())).body(created);
	}
}
