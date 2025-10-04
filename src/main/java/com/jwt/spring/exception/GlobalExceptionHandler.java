package com.jwt.spring.exception;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;

import com.jwt.spring.payload.ApiResponse;

@ControllerAdvice
public class GlobalExceptionHandler {

	@ExceptionHandler(InvalidTokenException.class)
	public ResponseEntity<ApiResponse<Void>> handleInvalidToken(InvalidTokenException ex) {
		return new ResponseEntity<>(ApiResponse.failure(ex.getMessage()), HttpStatus.UNAUTHORIZED);
	}

	@ExceptionHandler(TokenExpiredException.class)
	public ResponseEntity<ApiResponse<Void>> handleTokenExpired(TokenExpiredException ex) {
		return new ResponseEntity<>(ApiResponse.failure(ex.getMessage()), HttpStatus.UNAUTHORIZED);
	}

	@ExceptionHandler(RuntimeException.class)
	public ResponseEntity<ApiResponse<Void>> handleRuntimeException(RuntimeException ex) {
		return new ResponseEntity<>(ApiResponse.failure(ex.getMessage()), HttpStatus.BAD_REQUEST);
	}

	@ExceptionHandler(Exception.class)
	public ResponseEntity<ApiResponse<Void>> handleException(Exception ex) {
		return new ResponseEntity<>(ApiResponse.failure("An unexpected error occurred"),
				HttpStatus.INTERNAL_SERVER_ERROR);
	}
}
