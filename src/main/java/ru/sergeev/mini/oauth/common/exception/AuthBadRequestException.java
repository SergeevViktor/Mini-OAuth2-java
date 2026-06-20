package ru.sergeev.mini.oauth.common.exception;

public class AuthBadRequestException extends RuntimeException {
    public AuthBadRequestException(String message) {
        super(message);
    }
}
