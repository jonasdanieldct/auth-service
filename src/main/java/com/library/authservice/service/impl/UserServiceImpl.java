package com.library.authservice.service.impl;

import com.library.authservice.client.MemberServiceClient;
import com.library.authservice.dto.RegisterUserRequest;
import com.library.authservice.dto.RegisterUserResponse;
import com.library.authservice.entity.AppUser;
import com.library.authservice.exception.DuplicateEmailException;
import com.library.authservice.exception.MemberNotFoundException;
import com.library.authservice.repository.AppUserRepository;
import com.library.authservice.service.UserService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
@Transactional
public class UserServiceImpl implements UserService {

	private final AppUserRepository appUserRepository;
	private final PasswordEncoder passwordEncoder;
	private final MemberServiceClient memberServiceClient;

	@Override
	public RegisterUserResponse register(RegisterUserRequest request) {
		if (!memberServiceClient.memberExistsByEmail(request.getEmail())) {
			throw new MemberNotFoundException(request.getEmail());
		}

		if (appUserRepository.existsByEmail(request.getEmail())) {
			throw new DuplicateEmailException(request.getEmail());
		}

		AppUser user = AppUser.builder()
				.email(request.getEmail())
				.passwordHash(passwordEncoder.encode(request.getPassword()))
				.enabled(true)
				.build();

		AppUser saved = appUserRepository.save(user);
		return RegisterUserResponse.builder()
				.id(saved.getId())
				.email(saved.getEmail())
				.createdAt(saved.getCreatedAt())
				.build();
	}
}
