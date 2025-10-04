package com.jwt.spring.service;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import com.jwt.spring.entity.RefreshToken;
import com.jwt.spring.entity.User;
import com.jwt.spring.repository.RefreshTokenRepository;

import jakarta.servlet.http.HttpServletRequest;

@Service
public class RefreshTokenService {

	private final RefreshTokenRepository refreshTokenRepository;

	@Value("${jwt.refresh.expiration}")
	private long refreshTokenDurationMs;

	public RefreshTokenService(RefreshTokenRepository refreshTokenRepository) {
		this.refreshTokenRepository = refreshTokenRepository;
	}

	// Create a new refresh token, optionally linked to a parent
	public RefreshToken createRefreshToken(User user, HttpServletRequest request, RefreshToken parent) {
		SecureRandom random = new SecureRandom();
		byte[] bytes = new byte[64];
		random.nextBytes(bytes);
		String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);

		RefreshToken refreshToken = RefreshToken.builder().user(user).token(token)
				.expiryDate(Instant.now().plusMillis(refreshTokenDurationMs)).device(request.getHeader("User-Agent"))
				.ipAddress(request.getRemoteAddr()).parentToken(parent).revoked(false).build();

		return refreshTokenRepository.save(refreshToken);
	}

	public Optional<RefreshToken> findByToken(String token) {
		return refreshTokenRepository.findByToken(token);
	}

	public boolean isTokenValid(RefreshToken token) {
		return !token.isRevoked() && token.getExpiryDate().isAfter(Instant.now());
	}

	public void revokeToken(RefreshToken token) {
		token.setRevoked(true);
		refreshTokenRepository.save(token);
	}

	// Batch revoke all tokens for a user
	public void revokeAllTokensForUser(User user) {
		List<RefreshToken> tokens = refreshTokenRepository.findAllByUser(user);
		for (RefreshToken t : tokens)
			t.setRevoked(true);
		refreshTokenRepository.saveAll(tokens);
	}

	// Optional: revoke all tokens for a specific device
	public void revokeTokensForDevice(User user, String device) {
		List<RefreshToken> tokens = refreshTokenRepository.findAllByUserAndDevice(user, device);
		for (RefreshToken t : tokens)
			t.setRevoked(true);
		refreshTokenRepository.saveAll(tokens);
	}

	// Scheduled cleanup: remove revoked or expired tokens
	@Scheduled(cron = "0 0 0 * * ?") // every midnight
	public void cleanupExpiredTokens() {
		int deleted = refreshTokenRepository.deleteAllByRevokedTrueOrExpiryDateBefore(Instant.now());
		if (deleted > 0) {
			System.out.println("Cleaned up " + deleted + " revoked/expired refresh tokens.");
		}
	}
}
