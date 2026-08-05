package com.library.authservice.config;

import com.library.authservice.entity.AppUser;
import com.library.authservice.entity.AppUserRole;
import com.library.authservice.repository.AppUserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Seeds one STAFF login on startup, if it doesn't already exist. Staff aren't library members —
 * unlike {@code /api/users/register}, which requires a matching member-service Member before
 * creating credentials, this bypasses that check entirely. That's deliberate: member-service
 * requires a STAFF token to create a Member in the first place, so at least one staff account has
 * to exist before any Member (and therefore any member login) can. Dev-only default credentials,
 * same spirit as the seeded OAuth2 clients in {@link AuthorizationServerConfig}.
 */
@Configuration
@RequiredArgsConstructor
public class StaffUserSeeder {

	private static final String STAFF_EMAIL = "librarian@example.com";
	private static final String STAFF_PASSWORD = "changeme123";

	private final AppUserRepository appUserRepository;
	private final PasswordEncoder passwordEncoder;

	@Bean
	public CommandLineRunner seedStaffUser() {
		return args -> {
			if (!appUserRepository.existsByEmail(STAFF_EMAIL)) {
				AppUser staff = AppUser.builder()
						.email(STAFF_EMAIL)
						.passwordHash(passwordEncoder.encode(STAFF_PASSWORD))
						.enabled(true)
						.role(AppUserRole.STAFF)
						.build();
				appUserRepository.save(staff);
			}
		};
	}
}
