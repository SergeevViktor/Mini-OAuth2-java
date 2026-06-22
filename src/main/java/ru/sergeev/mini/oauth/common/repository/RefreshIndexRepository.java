package ru.sergeev.mini.oauth.common.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import ru.sergeev.mini.oauth.common.entity.RefreshIndex;

import java.util.Optional;

public interface RefreshIndexRepository extends JpaRepository<RefreshIndex, String> {
    Optional<RefreshIndex> findByRefreshId(String refreshId);
}