package ru.sergeev.mini.oauth.common.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import ru.sergeev.mini.oauth.common.entity.Revocation;

import java.util.Optional;

public interface RevocationRepository extends JpaRepository<Revocation, String> {
    Optional<Revocation> findByTokenIdAndTokenType(String tokenId, String tokenType);
}
