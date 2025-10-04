package com.jwt.spring.repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.transaction.annotation.Transactional;

import com.jwt.spring.entity.RefreshToken;
import com.jwt.spring.entity.User;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

	Optional<RefreshToken> findByToken(String token);

	// Delete all tokens for a user (logoutAll)
	void deleteByUser(User user);

	// Delete all revoked or expired tokens for cleanup
	@Transactional
	int deleteAllByRevokedTrueOrExpiryDateBefore(Instant now);

	// Find all tokens for a user (multi-device support)
	List<RefreshToken> findAllByUser(User user);

	// Optional: find tokens by device (if you want selective revocation)
	List<RefreshToken> findAllByUserAndDevice(User user, String device);
}
