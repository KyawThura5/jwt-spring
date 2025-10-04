package com.jwt.spring.controller;

import java.util.Map;

import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.jwt.spring.entity.RefreshToken;
import com.jwt.spring.entity.User;
import com.jwt.spring.exception.InvalidTokenException;
import com.jwt.spring.exception.TokenExpiredException;
import com.jwt.spring.payload.ApiResponse;
import com.jwt.spring.repository.UserRepository;
import com.jwt.spring.service.JwtService;
import com.jwt.spring.service.RefreshTokenService;
import com.jwt.spring.service.UserService;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

	private final AuthenticationManager authenticationManager;
	private final JwtService jwtService;
	private final UserService userService;
	private final UserRepository userRepository;
	private final RefreshTokenService refreshTokenService;

	public AuthController(AuthenticationManager authenticationManager, JwtService jwtService, UserService userService,
			UserRepository userRepository, RefreshTokenService refreshTokenService) {
		this.authenticationManager = authenticationManager;
		this.jwtService = jwtService;
		this.userService = userService;
		this.userRepository = userRepository;
		this.refreshTokenService = refreshTokenService;
	}

	@PostMapping("/register")
	public ResponseEntity<ApiResponse<User>> register(@RequestBody User user) {
		User savedUser = userService.register(user);
		return ResponseEntity.ok(ApiResponse.success(savedUser, "User registered successfully"));
	}

	@PostMapping("/login")
	public ResponseEntity<ApiResponse<Map<String, String>>> login(@RequestBody Map<String, String> request,
			HttpServletRequest servletRequest, HttpServletResponse servletResponse) {

		authenticationManager.authenticate(
				new UsernamePasswordAuthenticationToken(request.get("username"), request.get("password")));

		User user = userRepository.findByUsername(request.get("username")).orElseThrow();
		String accessToken = jwtService.generateAccessToken(user.getUsername());
		RefreshToken refreshToken = refreshTokenService.createRefreshToken(user, servletRequest, null);

		Cookie cookie = new Cookie("refreshToken", refreshToken.getToken());
		cookie.setHttpOnly(true);
		cookie.setSecure(true);
		cookie.setPath("/");
		cookie.setMaxAge((int) (refreshToken.getExpiryDate().toEpochMilli() - System.currentTimeMillis()) / 1000);
		servletResponse.addCookie(cookie);

		return ResponseEntity.ok(ApiResponse.success(Map.of("accessToken", accessToken), "Login successful"));
	}

	@PostMapping("/refresh")
	public ResponseEntity<ApiResponse<Map<String, String>>> refresh(HttpServletRequest request,
			HttpServletResponse response) {
		Cookie[] cookies = request.getCookies();
		String requestToken = null;
		if (cookies != null) {
			for (Cookie c : cookies) {
				if ("refreshToken".equals(c.getName()))
					requestToken = c.getValue();
			}
		}
		if (requestToken == null)
			throw new InvalidTokenException("Refresh token missing");

		RefreshToken oldToken = refreshTokenService.findByToken(requestToken)
				.orElseThrow(() -> new InvalidTokenException("Invalid refresh token"));

		if (!refreshTokenService.isTokenValid(oldToken))
			throw new TokenExpiredException("Refresh token expired or revoked");

		User user = oldToken.getUser();
		String newAccessToken = jwtService.generateAccessToken(user.getUsername());
		refreshTokenService.revokeToken(oldToken);

		RefreshToken newToken = refreshTokenService.createRefreshToken(user, request, oldToken);

		Cookie cookie = new Cookie("refreshToken", newToken.getToken());
		cookie.setHttpOnly(true);
		cookie.setSecure(true);
		cookie.setPath("/");
		cookie.setMaxAge((int) (newToken.getExpiryDate().toEpochMilli() - System.currentTimeMillis()) / 1000);
		response.addCookie(cookie);

		return ResponseEntity.ok(ApiResponse.success(Map.of("accessToken", newAccessToken), "Token refreshed"));
	}

	@PostMapping("/logout")
	public ResponseEntity<ApiResponse<Void>> logout(HttpServletRequest request, HttpServletResponse response) {
		Cookie[] cookies = request.getCookies();
		String requestToken = null;
		if (cookies != null) {
			for (Cookie c : cookies) {
				if ("refreshToken".equals(c.getName()))
					requestToken = c.getValue();
			}
		}

		if (requestToken != null) {
			refreshTokenService.findByToken(requestToken).ifPresent(refreshTokenService::revokeToken);
		}
		Cookie cookie = new Cookie("refreshToken", null);
		cookie.setHttpOnly(true);
		cookie.setSecure(true);
		cookie.setPath("/");
		cookie.setMaxAge(0);
		response.addCookie(cookie);

		return ResponseEntity.ok(ApiResponse.success("Logged out successfully"));
	}

	@PostMapping("/logoutAll")
	public ResponseEntity<ApiResponse<Void>> logoutAll() {
		User user = userService.getCurrentUser();
		refreshTokenService.revokeAllTokensForUser(user);
		return ResponseEntity.ok(ApiResponse.success("Logged out from all devices"));
	}

	@PostMapping("/logoutDevice")
	public ResponseEntity<ApiResponse<Void>> logoutDevice(@RequestBody Map<String, String> request) {
		String device = request.get("device");
		User user = userService.getCurrentUser();
		refreshTokenService.revokeTokensForDevice(user, device);
		return ResponseEntity.ok(ApiResponse.success("Logged out from device: " + device));
	}

}
