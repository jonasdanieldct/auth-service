package com.library.authservice.security;

import com.library.authservice.entity.AppUser;
import com.library.authservice.repository.AppUserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AppUserDetailsService implements UserDetailsService {

	private final AppUserRepository appUserRepository;

	@Override
	public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
		AppUser appUser = appUserRepository.findByEmail(email)
				.orElseThrow(() -> new UsernameNotFoundException("No user found for email: " + email));

		return User.withUsername(appUser.getEmail())
				.password(appUser.getPasswordHash())
				.disabled(!appUser.isEnabled())
				.authorities("ROLE_" + appUser.getRole().name())
				.build();
	}
}
