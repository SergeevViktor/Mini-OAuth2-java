package ru.sergeev.mini.oauth.auth.controller;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import ru.sergeev.mini.oauth.common.exception.*;

@RestControllerAdvice
public class AuthErrorHandler {

    @ExceptionHandler(AuthBadRequestException.class)
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    public ErrorResponse handleBadRequest(AuthBadRequestException e) {
        return new ErrorResponse(String.format("Bad request: %s", e.getMessage()));
    }

    @ExceptionHandler(AuthUnauthorizedException.class)
    @ResponseStatus(HttpStatus.UNAUTHORIZED)
    public ErrorResponse handleUnauthorized(AuthUnauthorizedException e) {
        return new ErrorResponse(String.format("Unauthorized: %s", e.getMessage()));
    }

    @ExceptionHandler(AuthForbiddenException.class)
    @ResponseStatus(HttpStatus.FORBIDDEN)
    public ErrorResponse handleForbidden(AuthForbiddenException e) {
        return new ErrorResponse(String.format("Forbidden: %s", e.getMessage()));
    }

    @ExceptionHandler(AuthConflictException.class)
    @ResponseStatus(HttpStatus.CONFLICT)
    public ErrorResponse handleConflict(AuthConflictException e) {
        return new ErrorResponse(String.format("Conflict: %s", e.getMessage()));
    }

    @ExceptionHandler(InternalServerException.class)
    @ResponseStatus(HttpStatus.INTERNAL_SERVER_ERROR)
    public ErrorResponse handleInternalServer(InternalServerException e) {
        return new ErrorResponse(String.format("Server error: %s", e.getMessage()));
    }

    @ExceptionHandler(Exception.class)
    @ResponseStatus(HttpStatus.INTERNAL_SERVER_ERROR)
    public ErrorResponse handleGeneric(Exception e) {
        return new ErrorResponse("Internal server error");
    }
}