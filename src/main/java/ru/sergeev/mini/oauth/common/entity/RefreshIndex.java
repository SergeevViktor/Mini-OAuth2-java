package ru.sergeev.mini.oauth.common.entity;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Data;
import java.time.Instant;

@Entity
@Table(name = "refresh_index")
@Data
public class RefreshIndex {
    @Id
    private String refreshId;

    private String userId;
    private String clientId;
    private Instant expiresAt;
    private boolean rotated;
}