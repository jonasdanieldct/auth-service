package com.library.authservice.service;

import com.library.authservice.dto.RegisterUserRequest;
import com.library.authservice.dto.RegisterUserResponse;

public interface UserService {

	RegisterUserResponse register(RegisterUserRequest request);

	RegisterUserResponse registerStaff(RegisterUserRequest request);
}
