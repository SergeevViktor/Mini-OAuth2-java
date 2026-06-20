package ru.sergeev.mini.oauth.common.entity;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Data;
import java.time.Instant;

@Entity
@Table(name = "revocation")
@Data
public class Revocation {
    @Id
    private String tokenId;
    private String tokenType;
    private Instant revokedAt;
    private Instant expiresAt;
}