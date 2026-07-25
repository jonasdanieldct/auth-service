package com.library.authservice.exception;

public class MemberNotFoundException extends RuntimeException {

	public MemberNotFoundException(String email) {
		super("No library member found for email: " + email);
	}
}
